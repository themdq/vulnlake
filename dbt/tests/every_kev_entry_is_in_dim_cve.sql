-- Only a warning: CISA can list a CVE before its record is in the CVE List.
{{ config(severity='warn') }}

select kev.cve_id
from {{ ref('kev_history') }} as kev
left join {{ ref('dim_cve') }} as cve on cve.cve_id = kev.cve_id
where kev.is_current and kev.is_listed and cve.cve_id is null
