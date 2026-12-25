package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// The same columns that vulnlake/extract_parquet.py writes, for a few rows.
var tables = map[string]string{
	"silver.cve_history": `
		select * from (values
			('CVE-1-1', timestamptz '2026-06-14 04:00:00+00', timestamptz '2026-07-02 05:00:00+00', 'PUBLISHED', 9.8, null, null, null),
			('CVE-1-1', timestamptz '2026-07-02 05:00:00+00', null, 'PUBLISHED', 9.8, 'active', 'yes', 'total'),
			('CVE-1-3', timestamptz '2026-07-02 00:00:00+00', null, 'PUBLISHED', null, null, null, null)
		) as t(cve_id, valid_from, valid_to, state, cvss_score, ssvc_exploitation, ssvc_automatable, ssvc_technical_impact)`,
	"silver.kev_history": `
		select * from (values
			('CVE-1-1', timestamptz '2026-07-02 18:00:00+00', timestamptz '2026-07-04 18:00:00+00', true, date '2026-07-02', 'Unknown'),
			('CVE-1-1', timestamptz '2026-07-04 18:00:00+00', null, false, null, null)
		) as t(cve_id, valid_from, valid_to, is_listed, date_added, ransomware_use)`,
	"silver.component_vuln": `
		select *, 'c' as package, 'GHSA-9' as osv_id, 'text' as summary from (values
			('web', 'pkg:pypi/a@1', 'CVE-1-1', timestamptz '2026-07-01 00:00:00+00', cast(null as timestamptz)),
			('worker', 'pkg:pypi/c@1', null, timestamptz '2026-07-01 00:00:00+00', null),
			('gone', 'pkg:pypi/a@1', 'CVE-1-1', timestamptz '2026-07-01 00:00:00+00', timestamptz '2026-07-02 12:00:00+00'),
			('web', 'pkg:pypi/b@1', 'CVE-1-1', timestamptz '2026-07-01 00:00:00+00', null),
			('web', 'pkg:pypi/a@1', 'CVE-1-2', timestamptz '2026-07-01 00:00:00+00', null),
			('web', 'pkg:pypi/old@1', 'CVE-1-2', timestamptz '2026-07-01 00:00:00+00', timestamptz '2026-07-02 12:00:00+00'),
			('worker', 'pkg:pypi/a@1', 'CVE-1-1', timestamptz '2026-07-01 00:00:00+00', timestamptz '2026-07-02 12:00:00+00'),
			('new', 'pkg:pypi/a@1', 'CVE-1-1', timestamptz '2026-07-03 06:00:00+00', null)
		) as t(asset_id, purl, cve_id, valid_from, valid_to)`,
	"silver.asset_component": `
		select * from (values
			('web', timestamptz '2026-06-30 00:00:00+00', cast(null as timestamptz)),
			('worker', timestamptz '2026-06-30 00:00:00+00', null),
			('new', timestamptz '2026-06-30 00:00:00+00', null),
			('gone', timestamptz '2026-06-30 00:00:00+00', timestamptz '2026-07-02 12:00:00+00')
		) as t(asset_id, valid_from, valid_to)`,
	"gold.backtest_workload": `
		select * from (values
			('signal', date '2026-07-02'), ('epss_only', date '2026-07-02'),
			('signal', date '2026-07-03'), ('epss_only', date '2026-07-03')
		) as t(rule_name, as_of_date)`,
	"gold.asset_deadline": `
		select * from (values
			(date '2026-07-02', 'gone', 'CVE-1-1', 'Severe', 'cvss_at_least 9.0', false, '60D', true, date '2026-07-01', date '2026-08-30'),
			(date '2026-07-02', 'worker', 'CVE-1-1', 'Severe', 'cvss_at_least 9.0', false, '60D', true, date '2026-07-01', date '2026-08-30'),
			(date '2026-07-02', 'web', 'CVE-1-1', 'Severe', 'cvss_at_least 9.0', false, '60D', true, date '2026-07-01', date '2026-08-30'),
			(date '2026-07-03', 'web', 'CVE-1-2', 'Backlog', null, false, 'FSU', false, date '2026-07-01', null),
			(date '2026-07-03', 'web', 'CVE-1-1', 'Exploited', 'kev_listed', true, '3DF', false, date '2026-07-01', date '2026-07-04')
		) as t(as_of_date, asset_id, cve_id, tier, reason, kev_listed, bod_outcome, ssvc_assumed, clock_start, due_date)`,
}

const summary = `{"rules":"v1","caveat":"KEV listing is not first exploitation.","days_without_epss":["2026-07-02"],"periods":[
	{"name":"Exploratory","first":"2026-06-16","last":"2026-12-23","results":[
		{"rule":"signal","caught":39,"missed":156,"unpublished":54,"rate":0.2,"interval":[0.15,0.262],"flagged_per_day":29197,"population":375000}]}]}`

func fixture(t *testing.T) string {
	t.Helper()
	folder := t.TempDir()
	for name, query := range tables {
		writeTable(t, folder, name, query)
	}
	if err := os.WriteFile(filepath.Join(folder, "backtest_summary.json"), []byte(summary), 0o600); err != nil {
		t.Fatal(err)
	}
	return folder
}

func writeTable(t *testing.T, folder, name, query string) {
	t.Helper()
	db, err := sql.Open("duckdb", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	path := filepath.Join(folder, name+".parquet")
	if _, err := db.Exec(fmt.Sprintf("copy (%s) to '%s' (format parquet)", query, path)); err != nil {
		t.Fatal(name, err)
	}
}

// get checks every answer against openapi.yaml, so the file cannot drift from the code.
func get(t *testing.T, folder, target string) (int, map[string]any) {
	t.Helper()
	handler, closeDB, err := newHandler(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	request := httptest.NewRequest(http.MethodGet, target, nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	document, err := openapi3.NewLoader().LoadFromFile("openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	router, err := gorillamux.NewRouter(document)
	if err != nil {
		t.Fatal(err)
	}
	route, params, err := router.FindRoute(request)
	if err != nil {
		t.Fatal(err)
	}
	err = openapi3filter.ValidateResponse(context.Background(), &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: request, PathParams: params, Route: route},
		Status:                 recorder.Code,
		Header:                 recorder.Header(),
		Body:                   readCloser{bytes.NewReader(recorder.Body.Bytes())},
		Options:                &openapi3filter.Options{IncludeResponseStatus: true},
	})
	if err != nil {
		t.Fatalf("%s does not match openapi.yaml: %v", target, err)
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return recorder.Code, body
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }

func TestCveShowsOnlyWhatWasPublicBeforeTheDate(t *testing.T) {
	folder := fixture(t)
	for _, test := range []struct {
		day          string
		exploitation any
		inKev        bool
	}{
		{"2026-07-02", nil, false},     // assessed five hours later
		{"2026-07-03", "active", true}, // and listed that evening
		{"2026-07-05", "active", false},
	} {
		status, body := get(t, folder, "/v1/cves/CVE-1-1?as_of="+test.day)
		if status != 200 || body["ssvc_exploitation"] != test.exploitation || body["in_kev"] != test.inKev {
			t.Errorf("%s: got %d %v", test.day, status, body)
		}
	}
}

func TestARecordPublishedAtTheCutoffIsNotYetPublic(t *testing.T) {
	folder := fixture(t)
	if status, _ := get(t, folder, "/v1/cves/CVE-1-3?as_of=2026-07-02"); status != 404 {
		t.Errorf("got %d", status)
	}
	if status, _ := get(t, folder, "/v1/cves/CVE-1-3?as_of=2026-07-03"); status != 200 {
		t.Errorf("got %d", status)
	}
}

func TestWorklistIsTheNewestDaySoonestDeadlineFirst(t *testing.T) {
	status, body := get(t, fixture(t), "/v1/assets/web/worklist")
	if status != 200 || body["as_of"] != "2026-07-03" {
		t.Fatalf("got %d %v", status, body)
	}
	items := body["items"].([]any)
	first, second := items[0].(map[string]any), items[1].(map[string]any)
	if first["cve_id"] != "CVE-1-1" || first["due_date"] != "2026-07-04" || fmt.Sprint(first["packages"]) != "[pkg:pypi/a@1 pkg:pypi/b@1]" {
		t.Errorf("first: %v", first)
	}
	if second["cve_id"] != "CVE-1-2" || second["due_date"] != nil || fmt.Sprint(second["packages"]) != "[pkg:pypi/a@1]" {
		t.Errorf("second: %v", second)
	}
}

func TestWorklistForAPastDay(t *testing.T) {
	_, body := get(t, fixture(t), "/v1/assets/web/worklist?as_of=2026-07-02")
	items := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["due_date"] != "2026-08-30" {
		t.Errorf("got %v", body)
	}
}

func TestAKnownAssetWithNothingLeftHasAnEmptyWorklist(t *testing.T) {
	folder := fixture(t)
	for _, target := range []string{"/v1/assets/worker/worklist", "/v1/assets/worker/worklist?as_of=2026-07-03"} {
		status, body := get(t, folder, target)
		if status != 200 || body["as_of"] != "2026-07-03" {
			t.Errorf("%s: got %d %v", target, status, body)
			continue
		}
		if items, isList := body["items"].([]any); !isList || len(items) != 0 {
			t.Errorf("%s: items are %v", target, body["items"])
		}
	}
	if _, body := get(t, folder, "/v1/assets/worker/worklist?as_of=2026-07-02"); len(body["items"].([]any)) != 1 {
		t.Errorf("before it was fixed: got %v", body)
	}
}

func TestAdvisoriesWithoutACveAreInTheWorklist(t *testing.T) {
	folder := fixture(t)
	for asset, want := range map[string]string{
		"web":    "[]",
		"worker": "[map[osv_id:GHSA-9 package:c summary:text]]", // though no CVE is left
	} {
		_, body := get(t, folder, "/v1/assets/"+asset+"/worklist")
		if got := fmt.Sprint(body["without_cve"]); got != want {
			t.Errorf("%s: got %s, want %s", asset, got, want)
		}
	}
}

func TestAnAssetThatLeftTheInventoryHasNoNewestWorklist(t *testing.T) {
	folder := fixture(t)
	status, body := get(t, folder, "/v1/assets/gone/worklist")
	if status != 404 || !strings.Contains(fmt.Sprint(body["error"]), "no packages in the inventory") {
		t.Errorf("got %d %v", status, body)
	}
	if status, body := get(t, folder, "/v1/assets/gone/worklist?as_of=2026-07-02"); status != 200 {
		t.Errorf("before it left: got %d %v", status, body)
	}
}

func TestEpssDaysFromBeforeTheBacktestGiveNoWorklist(t *testing.T) {
	folder := fixture(t)
	writeTable(t, folder, "gold.backtest_workload", "select 'signal' as rule_name, date '2026-06-01' as as_of_date where false")
	if status, body := get(t, folder, "/v1/assets/web/worklist"); status != 404 {
		t.Errorf("got %d %v", status, body)
	}
}

func TestBadRequests(t *testing.T) {
	folder := fixture(t)
	for target, want := range map[string]int{
		"/v1/cves/CVE-1-1?as_of=yesterday":          400,
		"/v1/cves/CVE-1-1?as_of=2026-02-30":         400,
		"/v1/cves/nonsense":                         400,
		"/v1/cves/CVE-9-9":                          404,
		"/v1/assets/nope/worklist":                  404,
		"/v1/assets/web/worklist?as_of=2020-01-01":  404,
		"/v1/assets/web/worklist?as_of=2026-07-01":  404, // matched only at that midnight
		"/v1/assets/web/worklist?as_of=2026-07-04":  404, // no EPSS scores yet
		"/v1/assets/new/worklist":                   404, // matched after the newest day began
		"/v1/assets/web/worklist?as_of=2026-07-02x": 400,
		"/v1/assets/x'%20or%20'1'='1/worklist":      404,
	} {
		status, body := get(t, folder, target)
		if status != want || body["error"] == "" {
			t.Errorf("%s: got %d %v, want %d", target, status, body, want)
		}
	}
}

func TestACveCannotBeAskedAboutTheFuture(t *testing.T) {
	folder := fixture(t)
	today := time.Now().UTC()
	for _, test := range []struct {
		day  time.Time
		want int
	}{
		{today, 200},
		{today.AddDate(0, 0, 1), 400},
	} {
		target := "/v1/cves/CVE-1-1?as_of=" + test.day.Format(dateFormat)
		if status, body := get(t, folder, target); status != test.want {
			t.Errorf("%s: got %d %v, want %d", target, status, body, test.want)
		}
	}
}

func TestWithoutAnExtractTheErrorIsNotShown(t *testing.T) {
	for _, target := range []string{"/v1/cves/CVE-1-1", "/v1/assets/web/worklist", "/v1/backtest"} {
		status, body := get(t, t.TempDir(), target)
		if status != 500 || body["error"] != "internal error" {
			t.Errorf("%s: got %d %v", target, status, body)
		}
	}
}

func TestAnAddressInUseIsAnError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := run(listener.Addr().String(), t.TempDir()); err == nil {
		t.Error("got no error")
	}
}

func TestBacktestIsServedAsWritten(t *testing.T) {
	status, body := get(t, fixture(t), "/v1/backtest")
	if status != 200 || !strings.Contains(body["caveat"].(string), "not first exploitation") {
		t.Errorf("got %d %v", status, body)
	}
}

func TestHealth(t *testing.T) {
	folder := fixture(t)
	writeTable(t, folder, "gold.asset_deadline", tables["gold.asset_deadline"]+" where false") // nothing left to fix
	if status, body := get(t, folder, "/healthz"); status != 200 || body["newest_day"] != "2026-07-03" {
		t.Errorf("got %d %v", status, body)
	}
	if status, _ := get(t, t.TempDir(), "/healthz"); status != 503 {
		t.Errorf("without an extract: got %d", status)
	}
}
