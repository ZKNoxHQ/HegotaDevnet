// Cross-check of the sponsored layout against go-ethereum's public-mempool shape rules (not run by npm test).
// Copy into a go-ethereum checkout (branch hegota-devnet-0) as core/txpool/framepool/zz_pqh_prefix_test.go and run
//   PQH_VECTOR=<path>/frametx/test/vectors/sponsored-secp256k1.json go test ./core/txpool/framepool -run TestPqhSponsoredPrefix -v
package framepool

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

func TestPqhSponsoredPrefix(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("PQH_VECTOR"))
	if err != nil {
		t.Skip("PQH_VECTOR not set")
	}
	var v struct {
		Sponsor        common.Address
		Sender         common.Address
		RawTransaction hexutil.Bytes
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var tx types.Transaction
	if err := tx.UnmarshalBinary(v.RawTransaction); err != nil {
		t.Fatal(err)
	}
	p, err := ClassifyPrefix(tx.Frames(), v.Sender)
	if err != nil {
		t.Fatalf("geth rejects the shape: %v", err)
	}
	if p.ProofFrames != 1 || p.VerifyFrame != 1 || p.PayFrame != 2 || p.End != 2 || p.Payer != v.Sponsor {
		t.Fatalf("unexpected prefix %+v", p)
	}
	if p.ExecutionGas != 50_000 || p.StateGas != 0 {
		t.Fatalf("prefix gas %d / %d", p.ExecutionGas, p.StateGas)
	}
	t.Logf("OK: geth recognizes [proof, only_verify, pay], payer %s, prefix gas %d <= MaxVerifyGas %d", p.Payer, p.ExecutionGas, MaxVerifyGas)
}
