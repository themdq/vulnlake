{#- The BOD 26-04 table as rows. Python reads and checks it: see src/vulnlake/bod.py. -#}
{% macro bod_table() %}
    {%- for row in var('bod') %}
    select
        {{ row.in_kev | lower }} as in_kev,
        {{ row.is_exposed | lower }} as is_exposed,
        '{{ row.automatable }}' as automatable,
        '{{ row.technical_impact }}' as technical_impact,
        '{{ row.outcome }}' as outcome,
        cast({{ row.days if row.days is not none else 'null' }} as integer) as days,
        {{ row.ssvc_assumed | lower }} as ssvc_assumed
    {{ "union all" if not loop.last }}
    {%- endfor %}
{% endmacro %}
