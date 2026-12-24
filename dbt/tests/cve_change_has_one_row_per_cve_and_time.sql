-- History orders changes by time, so two changes at the same moment would be ambiguous.
select cve_id, known_at
from {{ source('bronze', 'cve_change') }}
group by cve_id, known_at
having count(*) > 1
