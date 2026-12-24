-- Milestone 1 proof. Run: uv run dbt show --project-dir dbt --profiles-dir dbt --select m1_proof
-- 1. The day EPSS switched model. 2. One silent KEV ransomware flip.
with epss_days as (
    select score_date, min(model_version) as model_version
    from {{ ref('epss_daily') }}
    group by score_date
),

epss_switch as (
    select
        score_date,
        lag(model_version) over (order by score_date) as before,
        model_version as after
    from epss_days
),

kev_flip as (
    select
        valid_from,
        cve_id,
        lag(ransomware_use) over (partition by cve_id order by valid_from) as before,
        ransomware_use as after
    from {{ ref('kev_history') }}
)

select 'EPSS model switch' as event, score_date as event_date, null as cve_id, before, after
from epss_switch
where before <> after
union all
select 'KEV ransomware flip', cast(valid_from as date), cve_id, before, after
from kev_flip
where cve_id = 'CVE-2023-20867' and before <> after
order by event_date
