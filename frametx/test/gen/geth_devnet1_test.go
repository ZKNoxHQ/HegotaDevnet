// Cross-check of frametx's devnet-1 transactions and of the contracts against go-ethereum (not run by npm test).
// Input: test/gen/geth-cases.ts. Copy into a go-ethereum checkout (branch hegota-devnet-1) as
// core/txpool/framepool/zz_pqh_test.go and run
//   PQH_CASES=<out.json> go test ./core/txpool/framepool -run TestPqh -v
// Every case: same transaction hash, every frame succeeds in geth's state transition, 0.001 ETH delivered, expected payer.
// Mempool: the gas-key route passes ClassifyPrefix and the prefix simulation; the others are refused by ClassifyPrefix.
package framepool

import (
	"encoding/json"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

func TestPqh(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("PQH_CASES"))
	if err != nil {
		t.Skip("PQH_CASES not set")
	}
	var in struct {
		ChainId int64
		Code    map[common.Address]hexutil.Bytes
		Cases   []struct {
			Name        string
			Raw         hexutil.Bytes
			Hash        common.Hash
			Public      bool
			Sender      common.Address
			Payer       common.Address
			Recipient   common.Address
			Nonce       uint64
			AccountCode hexutil.Bytes
			Storage     map[common.Hash]common.Hash
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	config := *params.AllDevChainProtocolChanges
	config.ChainID = big.NewInt(in.ChainId)
	config.AmsterdamTime = new(uint64)
	head := &types.Header{Number: big.NewInt(1), Time: 100, Difficulty: new(big.Int), BaseFee: big.NewInt(7), GasLimit: 300_000_000}
	for _, c := range in.Cases {
		t.Run(c.Name, func(t *testing.T) {
			fresh := func() *state.StateDB {
				sdb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
				if err != nil {
					t.Fatal(err)
				}
				for a, code := range in.Code {
					sdb.SetCode(a, code, tracing.CodeChangeUnspecified)
				}
				sdb.SetCode(c.Sender, c.AccountCode, tracing.CodeChangeUnspecified)
				sdb.SetNonce(c.Sender, c.Nonce, tracing.NonceChangeUnspecified)
				for k, v := range c.Storage {
					sdb.SetState(c.Sender, k, v)
				}
				sdb.SetBalance(c.Sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
				sdb.SetBalance(c.Payer, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
				sdb.Finalise(config.Rules(head.Number, true, head.Time))
				return sdb
			}
			var tx types.Transaction
			if err := tx.UnmarshalBinary(c.Raw); err != nil {
				t.Fatal(err)
			}
			if tx.Hash() != c.Hash {
				t.Fatalf("hash %s, frametx says %s", tx.Hash(), c.Hash)
			}
			if err := tx.FrameTxValidateStatic(); err != nil {
				t.Fatal(err)
			}
			// mempool
			prefix, err := ClassifyPrefix(tx.Frames(), c.Sender)
			if c.Public != (err == nil) {
				t.Fatalf("public mempool shape: frametx says %v, geth %v", c.Public, err)
			}
			if c.Public {
				if err := simulate(&config, head, fresh(), &tx, prefix); err != nil {
					t.Fatalf("prefix simulation: %v", err)
				}
				t.Logf("mempool: admitted (shape + prefix simulation), prefix limits %d", prefix.ExecutionGas)
			} else {
				t.Logf("mempool: refused: %v", err)
			}
			// block
			sdb := fresh()
			msg, err := core.TransactionToMessage(&tx, types.MakeSigner(&config, head.Number, head.Time), head.BaseFee)
			if err != nil {
				t.Fatal(err)
			}
			evm := vm.NewEVM(vm.BlockContext{
				CanTransfer: core.CanTransfer, Transfer: core.Transfer, GetHash: func(uint64) common.Hash { return common.Hash{} },
				BlockNumber: head.Number, Time: head.Time, Difficulty: new(big.Int), Random: new(common.Hash), GasLimit: head.GasLimit,
				BaseFee: head.BaseFee, BlobBaseFee: big.NewInt(1),
			}, sdb, &config, vm.Config{})
			evm.SetTxContext(core.NewEVMTxContext(msg))
			res, err := core.ApplyMessage(evm, msg, core.NewGasPool(math.MaxInt64))
			if err != nil {
				t.Fatalf("invalid in a block: %v", err)
			}
			if got := sdb.GetBalance(c.Recipient); !got.Eq(uint256.NewInt(1e15)) {
				t.Fatalf("recipient got %s wei (vm error %v)", got, res.Err)
			}
			spent := new(uint256.Int).Sub(uint256.NewInt(1e18), sdb.GetBalance(c.Payer))
			if c.Payer == c.Sender {
				spent.Sub(spent, uint256.NewInt(1e15))
			} else if !sdb.GetBalance(c.Sender).Eq(uint256.NewInt(1e18 - 1e15)) {
				t.Fatal("the account paid gas")
			}
			t.Logf("block: executed, gas %d, fee %s wei paid by the expected payer", res.UsedGas, spent)
		})
	}
}
