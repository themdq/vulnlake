{#- One row per version of a KEV entry (SCD2), rebuilt from every catalog snapshot.
    A removal closes the listed version and opens one with is_listed = false. -#}

{%- set tracked = [
    'vendor_project', 'product', 'vulnerability_name', 'date_added', 'due_date',
    'short_description', 'required_action', 'ransomware_use', 'forensic_triage',
    'notes', 'cwes', 'extra_json',
] -%}

with snapshots as (
    select
        commit_sha,
        known_at,
        row_number() over (order by known_at, commit_sha) as snapshot_no
    from (select distinct commit_sha, known_at from {{ source('bronze', 'kev_snapshot') }}) as s
),

entries as (
    select k.*, s.snapshot_no
    from {{ source('bronze', 'kev_snapshot') }} as k
    inner join snapshots as s on k.commit_sha = s.commit_sha
),

first_seen as (
    select cve_id, min(snapshot_no) as first_snapshot_no
    from entries
    group by cve_id
),

-- Every CVE in every snapshot since it first appeared, so an absence becomes a row.
states as (
    select
        f.cve_id,
        s.snapshot_no,
        s.known_at,
        s.commit_sha,
        e.cve_id is not null as is_listed,
        {%- for column in tracked %}
        e.{{ column }}{{ "," if not loop.last }}
        {%- endfor %}
    from first_seen as f
    inner join snapshots as s on s.snapshot_no >= f.first_snapshot_no
    left join entries as e on e.cve_id = f.cve_id and e.snapshot_no = s.snapshot_no
),

changes as (
    select state.*
    from states as state
    left join states as previous
        on previous.cve_id = state.cve_id and previous.snapshot_no = state.snapshot_no - 1
    where previous.cve_id is null
        or previous.is_listed <> state.is_listed
        {%- for column in tracked %}
        or previous.{{ column }} is distinct from state.{{ column }}
        {%- endfor %}
),

versions as (
    select
        *,
        lead(known_at) over (partition by cve_id order by snapshot_no) as valid_to
    from changes
)

select
    cve_id,
    known_at as valid_from,
    valid_to,
    valid_to is null as is_current,
    is_listed,
    commit_sha,
    {%- for column in tracked %}
    {{ column }}{{ "," if not loop.last }}
    {%- endfor %}
from versions
