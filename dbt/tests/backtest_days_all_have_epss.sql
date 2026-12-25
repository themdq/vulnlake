-- An addition on a day without an EPSS file would be judged without scores.
-- Only a warning: now and then a day has no EPSS file, and it may never get one.
{{ config(severity='warn') }}

select distinct e.as_of_date
from {{ ref('backtest_event') }} as e
left join {{ ref('backtest_workload') }} as w on w.as_of_date = e.as_of_date
where w.as_of_date is null
