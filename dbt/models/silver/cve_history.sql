{#- One row per version of a CVE (SCD2). A new version starts only when a tracked value
    changes: most record updates touch references or wording we do not use. -#}

{%- set tracked = [
    'state', 'date_published', 'cvss_version', 'cvss_score',
    'ssvc_exploitation', 'ssvc_automatable', 'ssvc_technical_impact',
] -%}

with ordered as (
    select
        cve_id,
        known_at,
        commit_sha,
        {%- for column in tracked %}
        {{ column }},
        lag({{ column }}) over (partition by cve_id order by known_at) as previous_{{ column }},
        {%- endfor %}
        row_number() over (partition by cve_id order by known_at) as change_no
    from {{ source('bronze', 'cve_change') }}
),

changes as (
    select *
    from ordered
    where change_no = 1
        {%- for column in tracked %}
        or {{ column }} is distinct from previous_{{ column }}
        {%- endfor %}
),

versions as (
    select
        *,
        lead(known_at) over (partition by cve_id order by known_at) as valid_to
    from changes
)

select
    cve_id,
    known_at as valid_from,
    valid_to,
    valid_to is null as is_current,
    {%- for column in tracked %}
    {{ column }},
    {%- endfor %}
    commit_sha
from versions
