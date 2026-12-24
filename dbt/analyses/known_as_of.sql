-- What was publicly known about every CVE just before a moment in the past (UTC)?
-- Add `where cve_id = '...'` around it, or run with --limit -1 for all of them:
--   uv run dbt show --project-dir dbt --profiles-dir dbt --select known_as_of
--     --vars '{as_of: "2026-09-01 00:00:00"}'
{% set cutoff = "cast('" ~ var('as_of', '2026-12-01 00:00:00') ~ " UTC' as timestamp with time zone)" %}

with cve as (
    select h.*
    from {{ ref('cve_history') }} as h
    where {{ as_of('h', cutoff) }}
),

kev as (
    select h.*
    from {{ ref('kev_history') }} as h
    where {{ as_of('h', cutoff) }}
),

epss as (
    select e.*
    from {{ ref('epss_daily') }} as e
    where e.score_date = (
        select max(d.score_date)
        from {{ ref('epss_daily') }} as d
        where {{ known_before('d', cutoff) }}
    )
)

select
    coalesce(cve.cve_id, kev.cve_id) as cve_id,
    cve.state,
    cve.cvss_version,
    cve.cvss_score,
    cve.ssvc_exploitation,
    cve.ssvc_automatable,
    cve.ssvc_technical_impact,
    coalesce(kev.is_listed, false) as in_kev,
    kev.date_added as kev_date_added,
    kev.ransomware_use as kev_ransomware_use,
    epss.score_date as epss_score_date,
    epss.model_version as epss_model_version,
    epss.epss,
    epss.percentile as epss_percentile
from cve
full outer join kev on kev.cve_id = cve.cve_id
left join epss on epss.cve_id = coalesce(cve.cve_id, kev.cve_id)
order by 1
