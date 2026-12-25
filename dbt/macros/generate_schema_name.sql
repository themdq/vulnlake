{# Use `silver` and `gold` as they are, instead of dbt's default `main_silver`. Tests on AWS
   set a prefix, here and in sources.yml. #}
{% macro generate_schema_name(custom_schema_name, node) -%}
    {%- if custom_schema_name -%}
        {{ env_var('VULNLAKE_SCHEMA_PREFIX', '') }}{{ custom_schema_name | trim }}
    {%- else -%}
        {{ target.schema }}
    {%- endif -%}
{%- endmacro %}
