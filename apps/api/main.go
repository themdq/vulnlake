// Command api serves results from the Parquet extract. It computes no tier, deadline or
// rate: those come from dbt and Python, so there is one version of each rule.
package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/duckdb/duckdb-go/v2"
)

const (
	dateFormat   = "2006-01-02"
	queryTimeout = 10 * time.Second
)

var cvePattern = regexp.MustCompile(`^CVE-\d+-\d+$`)

type api struct {
	db     *sql.DB
	folder string
}

type problem struct {
	status  int
	message string
}

func (p problem) Error() string { return p.message }

func main() {
	address := flag.String("listen", "127.0.0.1:8080", "address to listen on")
	folder := flag.String("extract", "data/extract", "folder that `vulnlake daily` writes")
	flag.Parse()

	// The error is fatal only here, after run has closed the database.
	if err := run(*address, *folder); err != nil {
		log.Fatal(err)
	}
}

// run serves until the process is told to stop, or cannot listen.
func run(address, folder string) error {
	handler, closeDB, err := newHandler(folder)
	if err != nil {
		return err
	}
	defer closeDB()
	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      queryTimeout + 5*time.Second,
		IdleTimeout:       time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.Background(), queryTimeout)
		defer cancel()
		if err := server.Shutdown(deadline); err != nil {
			log.Print(err)
		}
	}()
	log.Printf("serving %s on http://%s", folder, address)
	err = server.ListenAndServe()
	stop()
	<-finished
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func newHandler(folder string) (http.Handler, func() error, error) {
	// Dates are compared with timestamps, so every connection must use UTC.
	connector, err := duckdb.NewConnector("", func(connection driver.ExecerContext) error {
		_, err := connection.ExecContext(context.Background(), "set TimeZone = 'UTC'", nil)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	a := &api{db: sql.OpenDB(connector), folder: folder}
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", a.answer(a.health))
	mux.Handle("GET /v1/cves/{id}", a.answer(a.cve))
	mux.Handle("GET /v1/assets/{id}/worklist", a.answer(a.worklist))
	mux.Handle("GET /v1/backtest", a.answer(a.backtest))
	return mux, a.db.Close, nil
}

// answer writes the result as JSON. Unexpected errors are logged, not shown.
func (a *api) answer(handle func(*http.Request) (any, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		status := http.StatusOK
		body, err := handle(r.WithContext(ctx))
		if err != nil {
			var known problem
			if !errors.As(err, &known) {
				log.Printf("%s: %v", r.URL.Path, err)
				known = problem{http.StatusInternalServerError, "internal error"}
			}
			status, body = known.status, map[string]string{"error": known.message}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			log.Printf("%s: %v", r.URL.Path, err)
		}
	})
}

// from reads a table's file on every query, so a new extract shows without a restart.
func (a *api) from(table string) string {
	path := filepath.Join(a.folder, table+".parquet")
	return "read_parquet('" + strings.ReplaceAll(path, "'", "''") + "')"
}

func (a *api) health(r *http.Request) (any, error) {
	var newest *time.Time
	query := "select max(as_of_date) from " + a.from("gold.backtest_workload")
	if err := a.db.QueryRowContext(r.Context(), query).Scan(&newest); err != nil {
		log.Printf("health: %v", err)
		return nil, problem{http.StatusServiceUnavailable, "the extract cannot be read"}
	}
	return map[string]any{"status": "ok", "newest_day": day(newest)}, nil
}

type cveState struct {
	CveID               string   `json:"cve_id"`
	AsOf                string   `json:"as_of"`
	State               *string  `json:"state"`
	CvssScore           *float64 `json:"cvss_score"`
	SsvcExploitation    *string  `json:"ssvc_exploitation"`
	SsvcAutomatable     *string  `json:"ssvc_automatable"`
	SsvcTechnicalImpact *string  `json:"ssvc_technical_impact"`
	InKev               bool     `json:"in_kev"`
	KevDateAdded        *string  `json:"kev_date_added"`
	KevRansomwareUse    *string  `json:"kev_ransomware_use"`
}

func (a *api) cve(r *http.Request) (any, error) {
	id := r.PathValue("id")
	if !cvePattern.MatchString(id) {
		return nil, problem{http.StatusBadRequest, "not a CVE ID, such as CVE-2023-20867"}
	}
	asOf, err := asOfDate(r)
	if err != nil {
		return nil, err
	}
	today := time.Now().UTC().Format(dateFormat)
	if asOf == nil {
		asOf = &today
	}
	if *asOf > today {
		return nil, problem{http.StatusBadRequest, "as_of must not be after today, " + today + " in UTC"}
	}
	query := `
		with visible_cve as (
			select * from ` + a.from("silver.cve_history") + `
			where cve_id = $1 and valid_from < cast($2 as date)
				and (valid_to is null or valid_to >= cast($2 as date))
		), visible_kev as (
			select * from ` + a.from("silver.kev_history") + `
			where cve_id = $1 and valid_from < cast($2 as date)
				and (valid_to is null or valid_to >= cast($2 as date))
		)
		select c.state, c.cvss_score, c.ssvc_exploitation, c.ssvc_automatable,
			c.ssvc_technical_impact, coalesce(k.is_listed, false), k.date_added, k.ransomware_use
		from visible_cve as c full join visible_kev as k on k.cve_id = c.cve_id`
	found := cveState{CveID: id, AsOf: *asOf}
	var added *time.Time
	err = a.db.QueryRowContext(r.Context(), query, id, *asOf).Scan(
		&found.State, &found.CvssScore, &found.SsvcExploitation, &found.SsvcAutomatable,
		&found.SsvcTechnicalImpact, &found.InKev, &added, &found.KevRansomwareUse)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, problem{http.StatusNotFound, "nothing was public about " + id + " before " + *asOf}
	}
	found.KevDateAdded = day(added)
	return found, err
}

type worklistItem struct {
	CveID       string   `json:"cve_id"`
	Packages    []string `json:"packages"`
	Tier        string   `json:"tier"`
	Reason      *string  `json:"reason"`
	InKev       bool     `json:"in_kev"`
	BodOutcome  string   `json:"bod_outcome"`
	SsvcAssumed bool     `json:"ssvc_assumed"`
	ClockStart  *string  `json:"clock_start"`
	DueDate     *string  `json:"due_date"`
}

type advisory struct {
	Package string  `json:"package"`
	OsvID   string  `json:"osv_id"`
	Summary *string `json:"summary"`
}

func (a *api) worklist(r *http.Request) (any, error) {
	asset := r.PathValue("id")
	asOf, err := asOfDate(r)
	if err != nil {
		return nil, err
	}
	if asOf, err = a.worklistDay(r.Context(), asset, asOf); err != nil {
		return nil, err
	}
	query := `
		select d.cve_id, cast(to_json(list_sort(list(distinct v.purl))) as varchar), d.tier, d.reason, d.kev_listed,
			d.bod_outcome, d.ssvc_assumed, d.clock_start, d.due_date
		from ` + a.from("gold.asset_deadline") + ` as d
		join ` + a.from("silver.component_vuln") + ` as v
			on v.asset_id = d.asset_id and v.cve_id = d.cve_id
			and v.valid_from < d.as_of_date
			and (v.valid_to is null or v.valid_to >= d.as_of_date)
		where d.asset_id = $1 and d.as_of_date = cast($2 as date)
		group by all
		order by d.due_date nulls last, d.cve_id`
	rows, err := a.db.QueryContext(r.Context(), query, asset, *asOf)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []worklistItem{}
	for rows.Next() {
		var item worklistItem
		var packages string
		var start, due *time.Time
		if err := rows.Scan(&item.CveID, &packages, &item.Tier, &item.Reason, &item.InKev,
			&item.BodOutcome, &item.SsvcAssumed, &start, &due); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(packages), &item.Packages); err != nil {
			return nil, err
		}
		item.ClockStart, item.DueDate = day(start), day(due)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	withoutCve, err := a.withoutCve(r.Context(), asset, *asOf)
	if err != nil {
		return nil, err
	}
	return map[string]any{"asset_id": asset, "as_of": *asOf, "items": items, "without_cve": withoutCve}, nil
}

// withoutCve lists the advisories that have no CVE, so no tier or deadline.
func (a *api) withoutCve(ctx context.Context, asset, asOf string) ([]advisory, error) {
	query := `
		select package, osv_id, summary from ` + a.from("silver.component_vuln") + `
		where asset_id = $1 and cve_id is null and valid_from < cast($2 as date)
			and (valid_to is null or valid_to >= cast($2 as date))
		order by package, osv_id`
	rows, err := a.db.QueryContext(ctx, query, asset, asOf)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := []advisory{}
	for rows.Next() {
		var next advisory
		if err := rows.Scan(&next.Package, &next.OsvID, &next.Summary); err != nil {
			return nil, err
		}
		found = append(found, next)
	}
	return found, rows.Err()
}

// worklistDay is the wanted day, or the newest one of all assets. An empty list on it means that
// nothing is left to fix, so a day that says nothing about the asset is an error: without EPSS
// scores, before the first match, or while it has no packages in the inventory. The same rule as
// days() in worklist.py.
func (a *api) worklistDay(ctx context.Context, asset string, wanted *string) (*string, error) {
	workload, inventory := a.from("gold.backtest_workload"), a.from("silver.asset_component")
	query := `
		with matched as (
			select min(valid_from) as first_match
			from ` + a.from("silver.component_vuln") + ` where asset_id = $1
		), wanted as (
			select coalesce(cast($2 as date), max(as_of_date)) as day from ` + workload + `
		)
		select w.day, m.first_match is not null, coalesce(
			w.day > m.first_match
			and w.day in (select as_of_date from ` + workload + `)
			and exists (
				select 1 from ` + inventory + `
				where asset_id = $1 and valid_from < w.day and (valid_to is null or valid_to >= w.day)
			), false)
		from matched as m, wanted as w`
	var chosen *time.Time
	var known, shown bool
	if err := a.db.QueryRowContext(ctx, query, asset, wanted).Scan(&chosen, &known, &shown); err != nil {
		return nil, err
	}
	if !known {
		return nil, problem{http.StatusNotFound, "unknown asset, or nothing ever matched it"}
	}
	if chosen == nil {
		return nil, problem{http.StatusNotFound, "no day has EPSS scores yet"}
	}
	if !shown {
		return nil, problem{http.StatusNotFound, "no worklist for this asset on " + *day(chosen) +
			": no EPSS scores, before its first match, or no packages in the inventory"}
	}
	return day(chosen), nil
}

func (a *api) backtest(*http.Request) (any, error) {
	content, err := os.ReadFile(filepath.Join(a.folder, "backtest_summary.json"))
	return json.RawMessage(content), err
}

// asOfDate is nil if the request does not give one.
func asOfDate(r *http.Request) (*string, error) {
	text := r.URL.Query().Get("as_of")
	if text == "" {
		return nil, nil
	}
	if _, err := time.Parse(dateFormat, text); err != nil {
		return nil, problem{http.StatusBadRequest, "as_of must be a date, such as 2026-12-24"}
	}
	return &text, nil
}

func day(value *time.Time) *string {
	if value == nil {
		return nil
	}
	text := value.Format(dateFormat)
	return &text
}
