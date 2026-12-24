{#- One row per match, for each period when neither the inventory nor OSV changed. -#}

with snapshots as (
    {{ snapshot_validity('osv') }}
),

matches as (
    select
        m.purl,
        m.osv_id,
        m.cve_id,
        m.summary,
        m.fixed_in,
        s.valid_from,
        s.valid_to
    from {{ source('bronze', 'osv_match') }} as m
    inner join snapshots as s on s.source_version = m.source_version
),

periods as (
    select
        c.asset_id,
        c.purl,
        c.package,
        c.version,
        c.is_exposed,
        m.osv_id,
        m.cve_id,
        m.summary,
        m.fixed_in,
        greatest(c.valid_from, m.valid_from) as valid_from,
        -- Not `least`: engines disagree about nulls, and null means "still true".
        case
            when c.valid_to is null then m.valid_to
            when m.valid_to is null then c.valid_to
            else least(c.valid_to, m.valid_to)
        end as valid_to
    from {{ ref('asset_component') }} as c
    inner join matches as m on m.purl = c.purl
)

select
    *,
    -- Safe for as-of queries: it is never later than the row's own valid_from.
    min(valid_from) over (partition by asset_id, coalesce(cve_id, osv_id)) as first_matched_at
from periods
where valid_to is null or valid_from < valid_to
