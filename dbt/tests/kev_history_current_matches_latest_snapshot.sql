-- The listed current versions must be exactly the entries in the newest catalog.
with latest as (
    select cve_id, due_date, ransomware_use
    from {{ source('bronze', 'kev_snapshot') }}
    where known_at = (select max(known_at) from {{ source('bronze', 'kev_snapshot') }})
),

listed as (
    select cve_id, due_date, ransomware_use
    from {{ ref('kev_history') }}
    where is_current and is_listed
)

(select 'missing from history' as problem, * from (select * from latest except select * from listed) as a)
union all
(select 'not in latest catalog' as problem, * from (select * from listed except select * from latest) as b)
