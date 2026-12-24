{{ config(materialized='view') }}

select
    cve_id,
    state,
    date_published,
    cvss_version,
    cvss_score,
    ssvc_exploitation,
    ssvc_automatable,
    ssvc_technical_impact,
    ssvc_exploitation is null as ssvc_missing,
    valid_from as last_changed_at
from {{ ref('cve_history') }}
where is_current
