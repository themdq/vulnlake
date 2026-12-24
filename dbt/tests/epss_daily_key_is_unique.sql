-- Checked on the newest month only: older months never change after loading.
select score_date, cve_id
from {{ ref('epss_daily') }}
where score_date >= (select date_trunc('month', max(score_date)) from {{ ref('epss_daily') }})
group by score_date, cve_id
having count(*) > 1
