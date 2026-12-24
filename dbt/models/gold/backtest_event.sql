{#- One row per rule and KEV addition: was the CVE flagged at midnight before its listing? -#}
{% set rules = var('rules') %}

with listed as (
    select
        cve_id,
        date_added,
        valid_from as kev_known_at,
        row_number() over (partition by cve_id order by valid_from) as listing_no
    from {{ ref('kev_history') }}
    where is_listed
),

-- The earlier of CISA's date and the first commit, so a late commit cannot help a rule.
additions as (
    select
        cve_id,
        kev_known_at,
        least(date_added, cast(kev_known_at as date)) as as_of_date
    from listed
    where listing_no = 1
),

in_window as (
    select *
    from additions
    where as_of_date >= date '{{ rules.backtest.first_listing_day }}'
),

states as (
    {{ state_as_of('in_window', per_cve=true) }}
),

judged as (
    select
        a.cve_id,
        a.kev_known_at,
        a.as_of_date,
        coalesce(s.state = 'PUBLISHED', false) as was_published,
        s.epss is not null as had_epss,
        s.ssvc_exploitation is not null as had_ssvc,
        {{ signal_tier() }} as tier,
        {%- for name, conditions in rules.baselines.items() %}
        {{ matches(conditions) }} as {{ name }}{{ "," if not loop.last }}
        {%- endfor %}
    from in_window as a
    left join states as s on s.cve_id = a.cve_id
),

per_rule as (
    select 'signal' as rule_name, *, {{ is_flagged_tier('tier') }} as was_flagged
    from judged
    {%- for name in rules.baselines %}
    union all
    select '{{ name }}' as rule_name, *, {{ name }} as was_flagged
    from judged
    {%- endfor %}
)

select
    '{{ rules.version }}' as rule_version,
    rule_name,
    cve_id,
    kev_known_at,
    as_of_date,
    case when was_published then tier end as tier,
    had_epss,
    had_ssvc,
    case
        when not was_published then 'not_published'
        when was_flagged then 'caught'
        else 'missed'
    end as outcome
from per_rule
