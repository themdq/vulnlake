{#- One row per package on an asset, for each version of the inventory. -#}

with snapshots as (
    {{ snapshot_validity('inventory') }}
)

select
    c.asset_id,
    c.purl,
    c.package,
    c.version,
    c.is_exposed,
    s.valid_from,
    s.valid_to
from {{ source('bronze', 'asset_component') }} as c
inner join snapshots as s on s.source_version = c.source_version
