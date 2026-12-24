{#- What was public about each CVE at midnight UTC on each `as_of_date` in `days`. EPSS is
    the file from the day before, so no score is newer than the cutoff.

    `days` is a CTE or model with an as_of_date column. With per_cve, it also has a cve_id
    and only that CVE is looked up. -#}
{% macro state_as_of(days, per_cve=false) %}
    select
        d.as_of_date,
        c.cve_id,
        c.state,
        c.cvss_score,
        c.ssvc_exploitation,
        c.ssvc_automatable,
        c.ssvc_technical_impact,
        k.date_added as kev_date_added,
        coalesce(k.is_listed, false) as kev_listed,
        e.epss
    from {{ days }} as d
    inner join {{ ref('cve_history') }} as c
        on {{ as_of('c', utc_midnight('d.as_of_date')) }}
        {%- if per_cve %} and c.cve_id = d.cve_id {%- endif %}
    left join {{ ref('kev_history') }} as k
        on k.cve_id = c.cve_id and {{ as_of('k', utc_midnight('d.as_of_date')) }}
    left join {{ ref('epss_daily') }} as e
        on e.cve_id = c.cve_id
        and e.score_date = {{ day_before('d.as_of_date') }}
        and {{ known_before('e', utc_midnight('d.as_of_date')) }}
{% endmacro %}
