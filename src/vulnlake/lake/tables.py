"""Schemas of the tables Python writes. dbt owns everything after bronze."""

from dataclasses import dataclass

import pyarrow as pa
from pyiceberg.catalog import Catalog
from pyiceberg.table import Table, TableProperties
from pyiceberg.transforms import MonthTransform

# PyIceberg retries a commit that another writer got ahead of, and an append then always goes
# through. Both writers may have read the same raw file, so the second one must fail instead.
_PROPERTIES = {TableProperties.COMMIT_NUM_RETRIES: "0"}
TIMESTAMP = pa.timestamp("us", tz="UTC")


def _required(name: str, kind: pa.DataType) -> pa.Field:
    return pa.field(name, kind, nullable=False)


@dataclass(frozen=True)
class TableDefinition:
    name: str
    schema: pa.Schema
    partition_by_month: str | None = None

    def ensure(self, catalog: Catalog) -> Table:
        """Open the table, creating it on first use."""
        if catalog.table_exists(self.name):
            table = catalog.load_table(self.name)
            if not _PROPERTIES.items() <= table.properties.items():  # made by an older version
                with table.transaction() as change:
                    change.set_properties(_PROPERTIES)
            return table
        namespace = self.name.split(".")[0]
        # Checked first: on AWS the databases exist and the pipeline may not create one.
        if not catalog.namespace_exists(namespace):
            catalog.create_namespace(namespace)
        with catalog.create_table_transaction(
            self.name, schema=self.schema, properties=_PROPERTIES
        ) as transaction:
            if self.partition_by_month:
                with transaction.update_spec() as spec:
                    spec.add_field(self.partition_by_month, MonthTransform())
        return catalog.load_table(self.name)


MANIFEST = TableDefinition(
    name="ops.manifest",
    schema=pa.schema(
        [
            _required("run_id", pa.string()),
            _required("source", pa.string()),
            _required("source_version", pa.string()),
            _required("source_date", pa.date32()),
            _required("known_at", TIMESTAMP),
            _required("fetched_at", TIMESTAMP),
            _required("sha256", pa.string()),
            _required("path", pa.string()),
            _required("status", pa.string()),
            pa.field("row_count", pa.int64()),  # null if the file was not loaded
        ]
    ),
)

KEV_SNAPSHOT = TableDefinition(
    name="bronze.kev_snapshot",
    schema=pa.schema(
        [
            _required("commit_sha", pa.string()),
            _required("cve_id", pa.string()),
            _required("known_at", TIMESTAMP),
            _required("vendor_project", pa.string()),
            _required("product", pa.string()),
            _required("vulnerability_name", pa.string()),
            _required("date_added", pa.date32()),
            _required("due_date", pa.date32()),
            _required("short_description", pa.string()),
            _required("required_action", pa.string()),
            pa.field("ransomware_use", pa.string()),
            pa.field("forensic_triage", pa.string()),
            pa.field("notes", pa.string()),
            pa.field("cwes", pa.list_(pa.string())),
            pa.field("extra_json", pa.string()),
            _required("run_id", pa.string()),
        ]
    ),
)

EPSS_DAILY = TableDefinition(
    name="bronze.epss_daily",
    schema=pa.schema(
        [
            _required("score_date", pa.date32()),
            _required("cve_id", pa.string()),
            _required("epss", pa.float64()),
            pa.field("percentile", pa.float64()),  # the first files did not have one
            _required("model_version", pa.string()),
            _required("known_at", TIMESTAMP),
            _required("run_id", pa.string()),
        ]
    ),
    partition_by_month="score_date",
)

CVE_CHANGE = TableDefinition(
    name="bronze.cve_change",
    schema=pa.schema(
        [
            _required("cve_id", pa.string()),
            _required("known_at", TIMESTAMP),
            _required("commit_sha", pa.string()),
            _required("state", pa.string()),
            pa.field("date_published", TIMESTAMP),
            pa.field("cvss_version", pa.string()),
            pa.field("cvss_score", pa.float64()),
            pa.field("ssvc_exploitation", pa.string()),  # null means not assessed
            pa.field("ssvc_automatable", pa.string()),
            pa.field("ssvc_technical_impact", pa.string()),
            pa.field("ssvc_timestamp", TIMESTAMP),  # kept for reference, never a filter
            _required("record_blob", pa.string()),
            _required("source_version", pa.string()),
            _required("run_id", pa.string()),
        ]
    ),
)

ASSET_COMPONENT = TableDefinition(
    name="bronze.asset_component",
    schema=pa.schema(
        [
            _required("source_version", pa.string()),
            _required("known_at", TIMESTAMP),
            _required("asset_id", pa.string()),
            _required("is_exposed", pa.bool_()),
            _required("purl", pa.string()),
            _required("package", pa.string()),
            _required("version", pa.string()),
            _required("run_id", pa.string()),
        ]
    ),
)

OSV_MATCH = TableDefinition(
    name="bronze.osv_match",
    schema=pa.schema(
        [
            _required("source_version", pa.string()),
            _required("known_at", TIMESTAMP),
            _required("purl", pa.string()),
            _required("osv_id", pa.string()),
            pa.field("cve_id", pa.string()),  # a few advisories have no CVE
            pa.field("summary", pa.string()),
            pa.field("fixed_in", pa.list_(pa.string())),
            _required("run_id", pa.string()),
        ]
    ),
)
