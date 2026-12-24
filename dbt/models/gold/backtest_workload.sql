{#- One row per rule and day: how many published CVEs, not yet in KEV, would be flagged?
    CVEs already in KEV are left out, because a rule gets no credit for knowing them. -#}
{% set rules = var('rules') %}

with days as (
    select distinct cast(score_date + interval '1' day as date) as as_of_date
    from {{ ref('epss_daily') }}
    where score_date >= {{ day_before("date '" ~ rules.backtest.first_listing_day ~ "'") }}
),

states as (
    {{ state_as_of('days') }}
),

flags as (
    select
        as_of_date,
        {{ signal_tier() }} as tier,
        {%- for name, conditions in rules.baselines.items() %}
        {{ matches(conditions) }} as {{ name }}{{ "," if not loop.last }}
        {%- endfor %}
    from states
    where state = 'PUBLISHED' and not kev_listed
),

totals as (
    select
        as_of_date,
        count(*) as total_count,
        sum(case when {{ is_flagged_tier('tier') }} then 1 else 0 end) as signal,
        {%- for name in rules.baselines %}
        sum(case when {{ name }} then 1 else 0 end) as {{ name }}{{ "," if not loop.last }}
        {%- endfor %}
    from flags
    group by as_of_date
)

{% for name in ['signal'] + rules.baselines.keys() | list %}
select
    '{{ rules.version }}' as rule_version,
    '{{ name }}' as rule_name,
    as_of_date,
    cast({{ name }} as bigint) as flagged_count,
    total_count
from totals
{% if not loop.last %}union all{% endif %}
{% endfor %}
