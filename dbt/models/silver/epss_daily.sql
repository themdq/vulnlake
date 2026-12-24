{#- EPSS is stored once, in bronze. Compare scores only within one model_version. -#}
{{ config(materialized='view') }}

select score_date, cve_id, epss, percentile, model_version, known_at
from {{ source('bronze', 'epss_daily') }}
