package verify

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// TestLeadReviewStateRules verifies that authorized_with_conditions can carry
// internally reviewed LEAD rows (never PASS, never FAIL) and rejects missing
// reviewer metadata, missing signed lead_review, or any unreviewed LEAD row.
func TestLeadReviewStateRules(t *testing.T) {
	dummyReview := base64.StdEncoding.EncodeToString([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`))

	t.Run("reviewed LEAD verifies under authorized_with_conditions", func(t *testing.T) {
		env, ring := resigned(t, "authorized.dsse.json", func(st map[string]any) {
			pred := st["predicate"].(map[string]any)
			pred["checks"] = []map[string]any{
				{"name": "Format and structure", "status": "PASS"},
				{"name": "Remote code", "status": "LEAD"},
			}
			pa := pred["promotion_authorization"].(map[string]any)
			pa["state"] = StateAuthorizedWithConditions
			pa["authorized"] = true
			pa["reviewed_by"] = "Alice Reviewer"
			pa["reviewed_leads"] = []string{"Remote code"}
			pa["review_expires"] = "2027-01-01T00:00:00Z"
			pa["lead_review"] = dummyReview
		})
		a, err := Verify(env, ring)
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if a.State != StateAuthorizedWithConditions || a.ReviewedBy != "Alice Reviewer" || len(a.ReviewedLeads) != 1 || a.ReviewedLeads[0] != "Remote code" {
			t.Fatalf("unexpected attestation fields: %+v", a)
		}
		// Strict policy still refuses conditional attestations and names the reviewer.
		if _, err := (Policy{Keys: ring}).Admit(env, a.SHA256); !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "Alice Reviewer") {
			t.Fatalf("strict policy = %v, want ErrPolicy naming reviewer", err)
		}
		// Policy with AllowConditions admits it.
		if _, err := (Policy{Keys: ring, AllowConditions: true}).Admit(env, a.SHA256); err != nil {
			t.Fatalf("AllowConditions policy failed: %v", err)
		}
	})

	t.Run("omitted LEAD row is refused", func(t *testing.T) {
		env, ring := resigned(t, "authorized.dsse.json", func(st map[string]any) {
			pred := st["predicate"].(map[string]any)
			pred["checks"] = []map[string]any{
				{"name": "Remote code", "status": "LEAD"},
				{"name": "Chat template", "status": "LEAD"},
			}
			pa := pred["promotion_authorization"].(map[string]any)
			pa["state"] = StateAuthorizedWithConditions
			pa["authorized"] = true
			pa["reviewed_by"] = "Alice Reviewer"
			pa["reviewed_leads"] = []string{"Remote code"}
			pa["lead_review"] = dummyReview
		})
		mustNotVerify(t, env, ring, "unreviewed LEAD")
	})

	t.Run("LEAD without signed lead_review is refused", func(t *testing.T) {
		env, ring := resigned(t, "authorized.dsse.json", func(st map[string]any) {
			pred := st["predicate"].(map[string]any)
			pred["checks"] = []map[string]any{
				{"name": "Remote code", "status": "LEAD"},
			}
			pa := pred["promotion_authorization"].(map[string]any)
			pa["state"] = StateAuthorizedWithConditions
			pa["authorized"] = true
			pa["reviewed_by"] = "Alice Reviewer"
			pa["reviewed_leads"] = []string{"Remote code"}
		})
		mustNotVerify(t, env, ring, "signed lead_review")
	})

	t.Run("FAIL is never cleared by a review", func(t *testing.T) {
		env, ring := resigned(t, "authorized.dsse.json", func(st map[string]any) {
			pred := st["predicate"].(map[string]any)
			pred["checks"] = []map[string]any{
				{"name": "Pickle opcode scan", "status": "FAIL"},
			}
			pa := pred["promotion_authorization"].(map[string]any)
			pa["state"] = StateAuthorizedWithConditions
			pa["authorized"] = true
			pa["reviewed_by"] = "Alice Reviewer"
			pa["reviewed_leads"] = []string{"Pickle opcode scan"}
			pa["lead_review"] = dummyReview
		})
		mustNotVerify(t, env, ring, "FAIL")
	})

	t.Run("state authorized over reviewed LEAD is refused", func(t *testing.T) {
		env, ring := resigned(t, "authorized.dsse.json", func(st map[string]any) {
			pred := st["predicate"].(map[string]any)
			pred["checks"] = []map[string]any{
				{"name": "Remote code", "status": "LEAD"},
			}
			pa := pred["promotion_authorization"].(map[string]any)
			pa["state"] = StateAuthorized
			pa["authorized"] = true
			pa["reviewed_by"] = "Alice Reviewer"
			pa["reviewed_leads"] = []string{"Remote code"}
			pa["lead_review"] = dummyReview
		})
		mustNotVerify(t, env, ring, "unreviewed LEAD")
	})
}
