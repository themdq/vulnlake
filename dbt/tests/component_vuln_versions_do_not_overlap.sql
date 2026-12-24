select a.asset_id, a.purl, a.osv_id, a.cve_id
from {{ ref('component_vuln') }} as a
inner join {{ ref('component_vuln') }} as b
    on b.asset_id = a.asset_id
    and b.purl = a.purl
    and b.osv_id = a.osv_id
    and coalesce(b.cve_id, '') = coalesce(a.cve_id, '')
    and b.valid_from > a.valid_from
    and (a.valid_to is null or b.valid_from < a.valid_to)

union all

select asset_id, purl, osv_id, cve_id
from {{ ref('component_vuln') }}
group by asset_id, purl, osv_id, cve_id, valid_from
having count(*) > 1
