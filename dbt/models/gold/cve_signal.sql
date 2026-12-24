{#- One row per day and CVE matched to any asset: its tier at midnight UTC, and why. -#}

with days as (
    select distinct cast(score_date + interval '1' day as date) as as_of_date
    from {{ ref('epss_daily') }}
),

matched as (
    select distinct d.as_of_date, v.cve_id
    from days as d
    inner join {{ ref('component_vuln') }} as v
        on {{ as_of('v', utc_midnight('d.as_of_date')) }}
    where v.cve_id is not null
),

known as (
    {{ state_as_of('matched', per_cve=true) }}
),

-- A match can be older than its CVE record, so nothing is dropped for lack of one.
states as (
    select
        m.as_of_date,
        m.cve_id,
        k.state,
        k.cvss_score,
        k.epss,
        k.ssvc_exploitation,
        k.ssvc_automatable,
        k.ssvc_technical_impact,
        k.kev_date_added,
        coalesce(k.kev_listed, false) as kev_listed
    from matched as m
    left join known as k on k.as_of_date = m.as_of_date and k.cve_id = m.cve_id
)

select
    '{{ var("rules").version }}' as rule_version,
    *,
    ssvc_exploitation is null as ssvc_missing,
    {{ signal_tier() }} as tier,
    {{ signal_reason() }} as reason
from states
