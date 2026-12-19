package paymos

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

type contractFile struct {
	BaseURL string `json:"base_url"`
	Vectors struct {
		PostSigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_signing"`
		PostEmptyBodySigning struct {
			APIKey        string `json:"api_key"`
			APISecret     string `json:"api_secret"`
			Timestamp     string `json:"timestamp"`
			Method        string `json:"method"`
			Path          string `json:"path"`
			Query         string `json:"query"`
			Body          string `json:"body"`
			BodySHA256    string `json:"body_sha256"`
			Signature     string `json:"signature"`
			Authorization string `json:"authorization"`
		} `json:"post_empty_body_signing"`
		GetQuerySigning struct {
			APIKey    string `json:"api_key"`
			APISecret string `json:"api_secret"`
			Timestamp string `json:"timestamp"`
			Method    string `json:"method"`
			Path      string `json:"path"`
			Query     string `json:"query"`
			Body      string `json:"body"`
			Signature string `json:"signature"`
		} `json:"get_query_signing"`
		Webhook struct {
			Secret    string `json:"secret"`
			Timestamp int64  `json:"timestamp"`
			Now       int64  `json:"now"`
			Tolerance int64  `json:"tolerance_seconds"`
			RawBody   string `json:"raw_body"`
			Signature string `json:"signature"`
			Header    string `json:"header"`
		} `json:"webhook"`
		TonWebhooks struct {
			Secret  string `json:"secret"`
			Now     int64  `json:"now"`
			Vectors []struct {
				Name      string `json:"name"`
				EventID   string `json:"event_id"`
				EventType string `json:"event_type"`
				Version   int    `json:"version"`
				Header    string `json:"header"`
				RawBody   string `json:"raw_body"`
				Expect    []struct {
					Path  []string `json:"path"`
					Value any      `json:"value"`
				} `json:"expect"`
			} `json:"vectors"`
		} `json:"ton_webhooks"`
		ProblemDetails struct {
			Flat  json.RawMessage `json:"flat"`
			Multi json.RawMessage `json:"multi"`
		} `json:"problem_details"`
	} `json:"vectors"`
}

func loadContract(t *testing.T) contractFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "contract.json"))
	if err != nil {
		t.Fatalf("read testdata/contract.json: %v", err)
	}
	var c contractFile
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("unmarshal contract.json: %v", err)
	}
	return c
}

// TestContractAll20ConformanceVectors pins and verifies all 20/20 canonical
// Paymos Merchant API request signing and webhook verification vectors self-contained
// inside testdata/contract.json.
func TestContractAll20ConformanceVectors(t *testing.T) {
	c := loadContract(t)

	if c.BaseURL != CanonicalAPIBaseURL {
		t.Fatalf("canonical base_url mismatch: got %q, want %q", CanonicalAPIBaseURL, c.BaseURL)
	}

	vectorCount := 0

	// Vector 1: POST request signing with JSON body.
	t.Run("01_post_signing", func(t *testing.T) {
		v := c.Vectors.PostSigning
		const pinnedSig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
		if v.Signature != pinnedSig {
			t.Fatalf("contract signature drift: got %q, want %q", v.Signature, pinnedSig)
		}
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, v.Query, []byte(v.Body), ts)
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if got.BodySHA256 != v.BodySHA256 {
			t.Fatalf("body_sha256 mismatch: got %q, want %q", got.BodySHA256, v.BodySHA256)
		}
		if got.Signature != pinnedSig {
			t.Fatalf("signature mismatch: got %q, want %q", got.Signature, pinnedSig)
		}
		if got.Authorization != v.Authorization {
			t.Fatalf("authorization mismatch: got %q, want %q", got.Authorization, v.Authorization)
		}
		if got.RequestTimestamp != v.Timestamp {
			t.Fatalf("timestamp mismatch: got %q, want %q", got.RequestTimestamp, v.Timestamp)
		}
	})
	vectorCount++

	// Vector 2: POST request signing with EMPTY body (body_hash must be "", never sha256("")).
	t.Run("02_post_empty_body_signing", func(t *testing.T) {
		v := c.Vectors.PostEmptyBodySigning
		const pinnedSig = "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
		if v.Signature != pinnedSig {
			t.Fatalf("contract signature drift: got %q, want %q", v.Signature, pinnedSig)
		}
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, v.Query, []byte(v.Body), ts)
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if got.BodySHA256 != "" {
			t.Fatalf("expected empty body_sha256 for empty POST body, got %q", got.BodySHA256)
		}
		if got.Signature != pinnedSig {
			t.Fatalf("signature mismatch: got %q, want %q", got.Signature, pinnedSig)
		}
		if got.Authorization != v.Authorization {
			t.Fatalf("authorization mismatch: got %q, want %q", got.Authorization, v.Authorization)
		}
	})
	vectorCount++

	// Vector 3: GET request signing with RFC 3986 sorted query + sorted repeated values.
	t.Run("03_get_query_signing", func(t *testing.T) {
		v := c.Vectors.GetQuerySigning
		const pinnedSig = "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
		if v.Signature != pinnedSig {
			t.Fatalf("contract signature drift: got %q, want %q", v.Signature, pinnedSig)
		}
		q, err := CanonicalQuery(map[string][]string{
			"status":     {"paid_over", "paid"},
			"project_id": {"prj/a"},
			"limit":      {"50"},
		})
		if err != nil {
			t.Fatalf("CanonicalQuery failed: %v", err)
		}
		if q != v.Query {
			t.Fatalf("canonical query mismatch: got %q, want %q", q, v.Query)
		}
		ts, err := strconv.ParseInt(v.Timestamp, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		got, err := SignRequest(v.APIKey, v.APISecret, v.Method, v.Path, q, []byte(v.Body), ts)
		if err != nil {
			t.Fatalf("SignRequest failed: %v", err)
		}
		if got.Signature != pinnedSig {
			t.Fatalf("GET signature mismatch: got %q, want %q", got.Signature, pinnedSig)
		}
	})
	vectorCount++

	// Vector 4: Dual-v1 webhook rotation verification & signing.
	t.Run("04_webhook_dual_v1", func(t *testing.T) {
		v := c.Vectors.Webhook
		const pinnedWebhookSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
		if v.Signature != pinnedWebhookSig {
			t.Fatalf("contract webhook signature drift: got %q, want %q", v.Signature, pinnedWebhookSig)
		}
		res, err := VerifyWebhook(v.Header, []byte(v.RawBody), []string{v.Secret}, v.Now, v.Tolerance)
		if err != nil {
			t.Fatalf("VerifyWebhook failed: %v", err)
		}
		if !res.Valid || res.Timestamp != v.Timestamp || res.EventID != "evt_123" || res.EventType != "invoice.paid" {
			t.Fatalf("unexpected verify result: %+v", res)
		}
		signed, err := SignWebhook(v.Secret, v.Timestamp, []byte(v.RawBody))
		if err != nil {
			t.Fatalf("SignWebhook failed: %v", err)
		}
		wantSingle := "t=" + strconv.FormatInt(v.Timestamp, 10) + ",v1=" + pinnedWebhookSig
		if signed != wantSingle {
			t.Fatalf("SignWebhook mismatch: got %q, want %q", signed, wantSingle)
		}
	})
	vectorCount++

	// Vectors 5..20: All 16 TON webhook conformance vectors (raw, friendly, v1, v2).
	if len(c.Vectors.TonWebhooks.Vectors) != 16 {
		t.Fatalf("expected 16 ton_webhooks vectors in contract.json, got %d", len(c.Vectors.TonWebhooks.Vectors))
	}
	for idx, tv := range c.Vectors.TonWebhooks.Vectors {
		vectorCount++
		t.Run("ton_"+strconv.Itoa(idx+1)+"_"+tv.Name, func(t *testing.T) {
			res, err := VerifyWebhook(tv.Header, []byte(tv.RawBody), []string{c.Vectors.TonWebhooks.Secret}, c.Vectors.TonWebhooks.Now, DefaultWebhookToleranceSeconds)
			if err != nil {
				t.Fatalf("VerifyWebhook(%s) failed: %v", tv.Name, err)
			}
			if !res.Valid || res.EventID != tv.EventID || res.EventType != tv.EventType || res.Version != tv.Version {
				t.Fatalf("metadata mismatch for %s: got %+v", tv.Name, res)
			}

			signed, err := SignWebhook(c.Vectors.TonWebhooks.Secret, c.Vectors.TonWebhooks.Now, []byte(tv.RawBody))
			if err != nil {
				t.Fatalf("SignWebhook(%s) failed: %v", tv.Name, err)
			}
			if signed != tv.Header {
				t.Fatalf("SignWebhook(%s) mismatch: got %q, want %q", tv.Name, signed, tv.Header)
			}

			var envelope struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal([]byte(tv.RawBody), &envelope); err != nil {
				t.Fatalf("unmarshal raw_body for %s: %v", tv.Name, err)
			}
			for _, exp := range tv.Expect {
				gotVal := lookupNestedValue(t, envelope.Data, exp.Path)
				if !reflect.DeepEqual(gotVal, exp.Value) {
					t.Fatalf("%s path %v mismatch: got %#v, want %#v", tv.Name, exp.Path, gotVal, exp.Value)
				}
			}
		})
	}

	if vectorCount != 20 {
		t.Fatalf("expected exactly 20 conformance vectors executed, got %d", vectorCount)
	}
}

func TestContractProblemDetailsFixtures(t *testing.T) {
	c := loadContract(t)

	flat := ParseProblemDetails(409, c.Vectors.ProblemDetails.Flat)
	if flat == nil || flat.Code != "conflict" || flat.Field != "client_request_id" || flat.Status != 409 {
		t.Fatalf("unexpected flat ProblemDetails: %+v", flat)
	}

	multi := ParseProblemDetails(400, c.Vectors.ProblemDetails.Multi)
	if multi == nil || multi.Code != "validation_failed" || len(multi.Errors) != 1 || multi.Errors[0].Field != "address" {
		t.Fatalf("unexpected multi ProblemDetails: %+v", multi)
	}
}

func lookupNestedValue(t *testing.T, root map[string]any, path []string) any {
	t.Helper()
	var cur any = root
	for _, seg := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("expected object at segment %q in path %v", seg, path)
		}
		next, exists := m[seg]
		if !exists {
			t.Fatalf("missing key %q in path %v", seg, path)
		}
		cur = next
	}
	return cur
}
