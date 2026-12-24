{#- When each snapshot of a source was the newest one. It comes from the manifest, so a
    snapshot without any rows still ends the one before it. -#}
{% macro snapshot_validity(source_name) %}
    select
        source_version,
        known_at as valid_from,
        lead(known_at) over (order by known_at) as valid_to
    from {{ source('ops', 'manifest') }}
    where source = '{{ source_name }}' and status = 'ok'
{% endmacro %}
