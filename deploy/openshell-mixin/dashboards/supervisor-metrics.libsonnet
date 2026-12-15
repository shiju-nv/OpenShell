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
    local metric(suffix) = 'openshell_supervisor_' + suffix + '{' + q.supervisorMetricsScope + '}';
    local rate(suffix) = 'rate(' + metric(suffix) + '[$__rate_interval])';
    local targets = q.metricsClusterLabel + ', ' + q.metricsInstanceLabel;
    [
      g.panel.row.new('Supervisor app listener and discovery') + {
        id: 28,
        collapsed: false,
        gridPos: { x: 0, y: y, w: 24, h: 1 },
        panels: [],
      },
      series(29,
             'App listener service inventory',
             'Locally registered services and services covered by current gateway acknowledgements across selected supervisors.',
             0,
             y + 1,
             'short',
             [
               { expr: 'sum(' + metric('app_listener_services_registered') + ')', legend: 'Registered' },
               { expr: 'sum(' + metric('app_listener_services_advertised') + ')', legend: 'Acknowledged' },
             ]),
      series(30,
             'App listener service changes',
             'Service additions, effective updates, and removals per second across selected supervisors.',
             12,
             y + 1,
             'ops',
             [
               { expr: 'sum(' + rate('app_listener_service_additions_total') + ')', legend: 'Added' },
               { expr: 'sum(' + rate('app_listener_service_updates_total') + ')', legend: 'Updated' },
               { expr: 'sum by (reason) (' + rate('app_listener_service_removals_total') + ')', legend: 'Removed · {{reason}}' },
             ]),
      series(31,
             'App listener registration failures',
             'Distinct rejected configurations per second, grouped by reason.',
             0,
             y + 8,
             'ops',
             [
               { expr: 'sum by (reason) (' + rate('app_listener_service_registration_failures_total') + ')', legend: '{{reason}}' },
             ]),
      series(32,
             'Discovery report outcomes',
             'Supervisor report outcomes and gateway acceptance failures per second, including retries. The same attempt can appear in both series. Use the gateway series to identify rejections and processing timeouts.',
             12,
             y + 8,
             'ops',
             [
               { expr: 'sum by (operation, outcome, reason) (' + rate('service_discovery_reports_total') + ')', legend: 'Supervisor · {{operation}} · {{outcome}} · {{reason}}' },
               {
                 expr: 'sum by (reason) (rate(openshell_server_service_discovery_report_failures_total{' + q.metricsScope + '}[$__rate_interval]))',
                 legend: 'Gateway · {{reason}}',
               },
             ]),
      series(33,
             'Discovery report duration p95',
             'Accepted reports measure from the first send to acknowledgement, including retries. Failed and cancelled attempts measure from the current send to its outcome.',
             0,
             y + 15,
             's',
             [
               { expr: 'histogram_quantile(0.95, sum by (le, operation, outcome) (' + rate('service_discovery_report_duration_seconds_bucket') + '))', legend: '{{operation}} · {{outcome}}' },
             ]),
      series(34,
             'Time since last discovery acknowledgement',
             'Latest acknowledgement age for each supervisor. Acknowledgements include withdrawals. Use service inventory to check coverage.',
             12,
             y + 15,
             's',
             [
               {
                 expr: 'time() - max by (' + targets + ') (' + metric('service_discovery_last_accepted_timestamp_seconds') + ' > 0)',
                 legend: '{{' + q.metricsClusterLabel + '}} · {{' + q.metricsInstanceLabel + '}}',
               },
             ]),
      g.panel.row.new('Supervisor egress latency') + {
        id: 35,
        collapsed: false,
        gridPos: { x: 0, y: y + 22, w: 24, h: 1 },
        panels: [],
      },
      series(36,
             'Policy evaluation p95',
             'Egress policy evaluation time by scope and result.',
             0,
             y + 23,
             's',
             [
               { expr: 'histogram_quantile(0.95, sum by (le, scope, result) (' + rate('policy_evaluation_duration_seconds_bucket') + '))', legend: '{{scope}} · {{result}}' },
             ],
             w=8),
      series(37,
             'Request inspection p95',
             'Time to inspect HTTP requests and WebSocket messages. Streaming HTTP requests are measured through the end of request-body inspection.',
             8,
             y + 23,
             's',
             [
               { expr: 'histogram_quantile(0.95, sum by (le, scope, inspection_type, result) (' + rate('request_inspection_duration_seconds_bucket') + '))', legend: '{{scope}} · {{inspection_type}} · {{result}}' },
             ],
             w=8),
      series(38,
             'Upstream connect p95',
             'Time to establish a new direct or proxied upstream connection.',
             16,
             y + 23,
             's',
             [
               { expr: 'histogram_quantile(0.95, sum by (le, route, result) (' + rate('upstream_connect_duration_seconds_bucket') + '))', legend: '{{route}} · {{result}}' },
             ],
             w=8),
    ],
}
