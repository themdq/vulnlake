{#- The only way backtest models may read history. Both macros are conditions for a `where`
    or `on` clause, so each row can have its own cutoff.

    Never select valid_to or is_current next to them: both say what happened later. -#}

{#- For history tables: the version that was public just before the cutoff. -#}
{% macro as_of(alias, cutoff) -%}
    ({{ alias }}.valid_from < {{ cutoff }}
        and ({{ alias }}.valid_to is null or {{ alias }}.valid_to >= {{ cutoff }}))
{%- endmacro %}

{#- For tables whose rows never change, such as EPSS: rows public before the cutoff. -#}
{% macro known_before(alias, cutoff) -%}
    {{ alias }}.known_at < {{ cutoff }}
{%- endmacro %}
