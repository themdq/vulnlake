select a.asset_id, a.purl
from {{ ref('asset_component') }} as a
inner join {{ ref('asset_component') }} as b
    on b.asset_id = a.asset_id
    and b.purl = a.purl
    and b.valid_from > a.valid_from
    and (a.valid_to is null or b.valid_from < a.valid_to)

union all

select asset_id, purl
from {{ ref('asset_component') }}
group by asset_id, purl, valid_from
having count(*) > 1
