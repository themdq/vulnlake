-- Each version must start before it ends, and end exactly where the next one starts.
select *
from (
    select
        cve_id,
        valid_from,
        valid_to,
        lead(valid_from) over (partition by cve_id order by valid_from) as next_valid_from
    from {{ ref('kev_history') }}
) as versions
where valid_to is distinct from next_valid_from
    or valid_from >= valid_to
