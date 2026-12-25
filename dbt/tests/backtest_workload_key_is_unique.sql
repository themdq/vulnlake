select rule_name, as_of_date
from {{ ref('backtest_workload') }}
group by rule_name, as_of_date
having count(*) > 1
