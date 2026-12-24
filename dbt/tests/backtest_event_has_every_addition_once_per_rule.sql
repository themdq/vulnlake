select rule_name, cve_id
from {{ ref('backtest_event') }}
group by rule_name, cve_id
having count(*) > 1

union all

-- Every rule must judge the same additions.
select rule_name, cast(count(*) as varchar)
from {{ ref('backtest_event') }}
group by rule_name
having count(*) <> (select count(distinct cve_id) from {{ ref('backtest_event') }})
