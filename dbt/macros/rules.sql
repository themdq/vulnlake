{#- Turn the conditions in config/rules/*.yml into SQL over the columns of `state_as_of`.
    A list matches when any item does. An item matches when all of its parts do.
    Missing data never matches: a null comparison counts as false. -#}
{% macro matches(conditions) -%}
    {%- set any_of = [] -%}
    {%- for condition in conditions -%}
        {%- set all_of = ['true'] -%}
        {%- for name, value in condition.items() -%}
            {%- if name == 'kev_listed' -%}
                {%- do all_of.append('kev_listed = ' ~ value | lower) -%}
            {%- elif name in ('ssvc_exploitation', 'ssvc_automatable') -%}
                {%- do all_of.append(name ~ " = '" ~ value ~ "'") -%}
            {%- elif name == 'epss_at_least' -%}
                {%- do all_of.append('epss >= ' ~ value) -%}
            {%- elif name == 'cvss_at_least' -%}
                {%- do all_of.append('cvss_score >= ' ~ value) -%}
            {%- else -%}
                {{ exceptions.raise_compiler_error('Unknown condition in the rules file: ' ~ name) }}
            {%- endif -%}
        {%- endfor -%}
        {%- do any_of.append('(' ~ all_of | join(' and ') ~ ')') -%}
    {%- endfor -%}
    coalesce({{ any_of | join(' or ') }}, false)
{%- endmacro %}

{% macro signal_tier() -%}
    case
        {%- for tier in var('rules').tiers %}
        when {{ matches(tier['any']) }} then '{{ tier.name }}'
        {%- endfor %}
    end
{%- endmacro %}

{% macro is_flagged_tier(column) -%}
    {{ column }} in ('{{ var("rules").flagged_tiers | join("', '") }}')
{%- endmacro %}

{% macro utc_midnight(day) -%}
    cast({{ day }} as timestamp) at time zone 'UTC'
{%- endmacro %}

{% macro day_before(day) -%}
    cast({{ day }} - interval '1' day as date)
{%- endmacro %}

{#- The first condition of the first matching tier, or null for the catch-all tier. -#}
{% macro signal_reason() -%}
    case
        {%- for tier in var('rules').tiers %}
        {%- for condition in tier['any'] if condition %}
        {%- set parts = [] %}
        {%- for name, value in condition.items() %}
            {%- do parts.append(name if value is sameas true else name ~ ' ' ~ value) %}
        {%- endfor %}
        when {{ matches([condition]) }} then '{{ parts | join(", ") }}'
        {%- endfor %}
        {%- endfor %}
    end
{%- endmacro %}
