// SPDX-License-Identifier: Apache-2.0

local g = import 'github.com/grafana/grafonnet/gen/grafonnet-latest/main.libsonnet';
local source = '${metrics}';
local series(id, title, description, x, y, unit, targets, w=12) =
  g.panel.timeSeries.new(title)
  + g.panel.timeSeries.panelOptions.withGridPos(h=7, w=w, x=x, y=y)
  + g.panel.timeSeries.panelOptions.withDescription(description)
  + g.panel.timeSeries.queryOptions.withDatasource('prometheus', source)
  + g.panel.timeSeries.queryOptions.withTargets([
    g.query.prometheus.new(source, target.expr) + {
      refId: std.char(65 + index),
      legendFormat: target.legend,
      range: true,
      instant: false,
      editorMode: 'code',
    }
    for index in std.range(0, std.length(targets) - 1)
    for target in [targets[index]]
  ])
  + {
    id: id,
    fieldConfig: {
      defaults: {
        unit: unit,
        noValue: 'No observations',
        min: 0,
        color: { mode: 'palette-classic' },
        custom: { lineWidth: 1, fillOpacity: 8, showPoints: 'never', spanNulls: false },
      },
      overrides: [],
    },
    options: {
      tooltip: { mode: 'multi', sort: 'desc' },
      legend: { displayMode: 'list', placement: 'bottom', showLegend: true, calcs: [] },
    },
  };

{
  panels(q, y):
    local metric(suffix) = 'openshell_server_database_' + suffix + '{' + q.metricsScope + '}';
    local rate(suffix) = 'rate(' + metric(suffix) + '[$__rate_interval])';
    [
      g.panel.row.new('Gateway database') + {
        id: 39,
        collapsed: false,
        gridPos: { x: 0, y: y, w: 24, h: 1 },
        panels: [],
      },
      g.panel.stat.new('Database backend')
      + g.panel.stat.panelOptions.withGridPos(h=4, w=24, x=0, y=y + 1)
      + g.panel.stat.panelOptions.withDescription('Configured backend across selected gateway targets. This is configuration information, not a readiness signal.')
      + g.panel.stat.queryOptions.withDatasource('prometheus', source)
      + g.panel.stat.queryOptions.withTargets([
        g.query.prometheus.new(source, 'max by (backend) (' + metric('info') + ')') + {
          refId: 'A',
          legendFormat: '{{backend}}',
          instant: true,
          range: false,
          editorMode: 'code',
        },
      ])
      + { id: 40, options: { textMode: 'name', graphMode: 'none', colorMode: 'none', reduceOptions: { calcs: ['lastNotNull'], fields: '', values: false } }, fieldConfig: { defaults: { noValue: 'No observations' }, overrides: [] } },
      series(41,
             'Database operation rate',
             'Logical store calls per second; a call can execute multiple SQL statements or transactions.',
             0,
             y + 5,
             'ops',
             [{ expr: 'sum by (backend, operation, object_type) (' + rate('operations_total') + ')', legend: '{{backend}} · {{operation}} · {{object_type}}' }]),
      series(42,
             'Database operation p95',
             'End-to-end logical operation latency including connection checkout, SQL and decoding.',
             12,
             y + 5,
             's',
             [{ expr: 'histogram_quantile(0.95, sum by (le, backend, operation, object_type) (' + rate('operation_duration_seconds_bucket') + '))', legend: '{{backend}} · {{operation}} · {{object_type}}' }]),
      series(43,
             'Database operation outcomes',
             'Expected conflicts, errors and caller cancellation are separate outcomes. Cancellation does not establish transaction rollback.',
             0,
             y + 12,
             'ops',
             [{ expr: 'sum by (backend, outcome) (' + rate('operations_total') + ')', legend: '{{backend}} · {{outcome}}' }]),
      series(44,
             'Connection checkout outcomes',
             'Connection checkout attempts by data or mutation-lock pool. No observations are expected for SQLite.',
             12,
             y + 12,
             'ops',
             [{ expr: 'sum by (pool, outcome) (' + rate('pool_acquires_total') + ')', legend: '{{pool}} · {{outcome}}' }]),
      series(45,
             'Connection checkout p95',
             'Connection checkout time, including opening connections and refreshing credentials when needed. No observations are expected for SQLite.',
             0,
             y + 19,
             's',
             [{ expr: 'histogram_quantile(0.95, sum by (le, pool, outcome) (' + rate('pool_acquire_duration_seconds_bucket') + '))', legend: '{{pool}} · {{outcome}}' }]),
    ],
}
