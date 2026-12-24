{#- One row per day, asset and CVE: when must it be fixed under BOD 26-04?

    The clock starts at the earlier of CISA's listing and our first match. If a CVE becomes
    more urgent later, the deadline moves but the clock does not. -#}

with bod as (
    {{ bod_table() }}
),

matched as (
    select
        s.as_of_date,
        v.asset_id,
        v.cve_id,
        v.is_exposed,
        min(cast(v.first_matched_at as date)) as first_matched_on
    from {{ ref('cve_signal') }} as s
    inner join {{ ref('component_vuln') }} as v
        on v.cve_id = s.cve_id and {{ as_of('v', utc_midnight('s.as_of_date')) }}
    group by s.as_of_date, v.asset_id, v.cve_id, v.is_exposed
),

clocks as (
    select
        m.as_of_date,
        m.asset_id,
        m.cve_id,
        s.rule_version,
        s.tier,
        s.reason,
        s.kev_listed,
        b.outcome as bod_outcome,
        b.days,
        b.ssvc_assumed,
        case
            when s.kev_listed and s.kev_date_added < m.first_matched_on then s.kev_date_added
            else m.first_matched_on
        end as clock_start
    from matched as m
    inner join {{ ref('cve_signal') }} as s
        on s.as_of_date = m.as_of_date and s.cve_id = m.cve_id
    left join bod as b
        on b.in_kev = s.kev_listed
        and b.is_exposed = m.is_exposed
        and b.automatable = coalesce(s.ssvc_automatable, 'missing')
        and b.technical_impact = coalesce(s.ssvc_technical_impact, 'missing')
)

select
    as_of_date,
    asset_id,
    cve_id,
    rule_version,
    tier,
    reason,
    kev_listed,
    bod_outcome,
    ssvc_assumed,
    clock_start,
    cast({{ dbt.dateadd('day', 'days', 'clock_start') }} as date) as due_date
from clocks
