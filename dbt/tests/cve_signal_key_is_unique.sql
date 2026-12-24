select as_of_date, cve_id
from {{ ref('cve_signal') }}
group by as_of_date, cve_id
having count(*) > 1
