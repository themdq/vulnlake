select as_of_date, asset_id, cve_id
from {{ ref('asset_deadline') }}
group by as_of_date, asset_id, cve_id
having count(*) > 1
