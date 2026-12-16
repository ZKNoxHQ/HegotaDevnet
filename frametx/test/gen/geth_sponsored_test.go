// Cross-check of frametx's sponsored PQ frame tx against go-ethereum's hegota-devnet-0 code (not run by npm test).
// Copy into a go-ethereum checkout (branch hegota-devnet-0) as core/vm/zz_pqh_sponsored_test.go and run
//   PQH_VECTOR=<path>/frametx/test/vectors/sponsored-secp256k1.json go test ./core/vm -run TestPqhSponsored -v
// It decodes the raw tx with geth, compares geth's signature hash and transaction hash with frametx's, and runs
// geth's SECP256K1_VERIFIER (0x81a1) on the resolved claim of frame 0 (key ‖ sig hash ‖ v ‖ r ‖ s).
package vm

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"
)

func TestPqhSponsored(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("PQH_VECTOR"))
	if err != nil {
		t.Skip("PQH_VECTOR not set")
	}
	var v struct {
		Sponsor        common.Address
		Sender         common.Address
		ChainId        uint64
		SigHash        common.Hash
		TxHash         common.Hash
		RawTransaction hexutil.Bytes
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(v.RawTransaction); err != nil {
		t.Fatalf("geth cannot decode the tx: %v", err)
	}
	if err := tx.FrameTxValidateStatic(); err != nil {
		t.Fatalf("static constraints: %v", err)
	}
	if tx.Hash() != v.TxHash {
		t.Fatalf("tx hash: geth %x, frametx %x", tx.Hash(), v.TxHash)
	}
	sigHash := types.LatestSignerForChainID(new(big.Int).SetUint64(v.ChainId)).Hash(&tx)
	if sigHash != v.SigHash {
		t.Fatalf("sig hash: geth %x, frametx %x", sigHash, v.SigHash)
	}
	frames := tx.Frames()
	key, msg, proof := frames[0].ResolveClaim(sigHash)
	if key != types.AddressClaimKey(v.Sponsor) || msg != sigHash {
		t.Fatalf("claim: key %x msg %x", key, msg)
	}
	input := append(append(key.Bytes(), msg.Bytes()...), proof...)
	verify := protocolVerifiersBogota[params.Secp256k1VerifierAddress].Verify
	if !verify(input) {
		t.Fatal("geth's SECP256K1_VERIFIER rejects the sponsor's proof")
	}
	input[100] ^= 1
	if verify(input) {
		t.Fatal("tampered proof accepted")
	}
	t.Logf("OK: geth decodes the tx, same sig hash %x and tx hash %x, SECP256K1_VERIFIER accepts the claim of %s",
		sigHash, tx.Hash(), v.Sponsor)
}
