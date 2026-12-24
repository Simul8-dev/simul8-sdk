// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:SDK
// SPDX-License-Identifier: Apache-2.0

//! # Simul8 SDUI admin surface
//!
//! Every Simul8 service serves `GET /v1/admin/ui/{page}` and
//! `GET /v1/admin/{resource}` in the exact envelope the Dash renderer reads:
//!
//! ```text
//! { "response_type": "page", "page": { "title": ..., "widgets": [...] } }
//! { "data": [ {...}, ... ] }
//! ```
//!
//! A page that cannot show a record is a placeholder that looks like an admin
//! surface. This crate builds the real shapes: a data table wired to a data
//! endpoint, the empty state a new environment starts in, and the row actions
//! the renderer posts.
//!
//! Design reference: `simul8/DESIGN.md` section 6.

#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One column of an admin data table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Column {
    /// The row-data key the column reads.
    pub key: String,
    /// The column header.
    pub label: String,
    /// Logical pixel width (0.0 = renderer default).
    pub width: f64,
    /// Whether the column sorts client-side.
    pub sortable: bool,
    /// Optional formatter hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

impl Column {
    /// Build a column.
    #[must_use]
    pub fn new(key: &str, label: &str, width: f64) -> Self {
        Self {
            key: key.to_string(),
            label: label.to_string(),
            width,
            sortable: true,
            format: None,
        }
    }

    /// Attach a formatter hint (e.g. `datetime`).
    #[must_use]
    pub fn format(mut self, format: &str) -> Self {
        self.format = Some(format.to_string());
        self
    }
}

/// One list resource an admin page shows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resource {
    /// The route fragment the resource answers to, e.g. `"simulators"`.
    pub key: String,
    /// The heading shown above the table.
    pub title: String,
    /// The path the renderer fetches rows from.
    pub data_endpoint: String,
    /// The columns, in display order.
    pub columns: Vec<Column>,
    /// Shown when the resource has no rows.
    pub empty_title: String,
    /// Shown under the empty title.
    pub empty_body: String,
    /// A per-row action (posts to an endpoint with `{row.id}` substituted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_action: Option<RowAction>,
    /// Whether the table offers client-side sorting.
    pub sortable: bool,
    /// Whether the table offers client-side filtering.
    pub filterable: bool,
}

/// A per-row action button.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RowAction {
    /// The button label.
    pub label: String,
    /// The endpoint the renderer posts to (relative to `/v1/admin/`).
    pub endpoint: String,
}

impl Resource {
    /// Start a resource: its key, heading, and row source.
    #[must_use]
    pub fn new(key: &str, title: &str, data_endpoint: &str) -> Self {
        Self {
            key: key.to_string(),
            title: title.to_string(),
            data_endpoint: data_endpoint.to_string(),
            columns: Vec::new(),
            empty_title: format!("No {title}"),
            empty_body: "Nothing has been recorded in this environment yet.".to_string(),
            row_action: None,
            sortable: true,
            filterable: true,
        }
    }

    /// Add a column.
    #[must_use]
    pub fn column(mut self, key: &str, label: &str, width: f64) -> Self {
        self.columns.push(Column::new(key, label, width));
        self
    }

    /// Add a column with a formatter hint.
    #[must_use]
    pub fn column_format(mut self, key: &str, label: &str, format: &str, width: f64) -> Self {
        self.columns
            .push(Column::new(key, label, width).format(format));
        self
    }

    /// Give the resource its empty state.
    #[must_use]
    pub fn empty(mut self, title: &str, body: &str) -> Self {
        self.empty_title = title.to_string();
        self.empty_body = body.to_string();
        self
    }

    /// Attach a per-row action.
    #[must_use]
    pub fn row_action(mut self, label: &str, endpoint: &str) -> Self {
        self.row_action = Some(RowAction {
            label: label.to_string(),
            endpoint: endpoint.to_string(),
        });
        self
    }

    /// Render this resource as the widget object the renderer expects.
    #[must_use]
    pub fn to_widget(&self) -> Value {
        let columns: Vec<Value> = self
            .columns
            .iter()
            .map(|c| {
                serde_json::json!({
                    "key": c.key,
                    "label": c.label,
                    "width": c.width,
                    "sortable": c.sortable,
                    "format": c.format,
                })
            })
            .collect();
        let mut table = serde_json::json!({
            "type": "DataTable",
            "columns": columns,
            "data_endpoint": self.data_endpoint,
            "sortable": self.sortable,
            "filterable": self.filterable,
            "empty_message": format!("{} - {}", self.empty_title, self.empty_body),
            "row_actions": match &self.row_action {
                Some(action) => vec![serde_json::json!({
                    "label": action.label,
                    "endpoint": action.endpoint,
                })],
                None => Vec::new(),
            },
        });
        if let Some(action) = &self.row_action {
            table["row_actions"] = serde_json::json!([{
                "label": action.label,
                "endpoint": action.endpoint,
            }]);
        }
        table
    }
}

/// An SDUI page definition returned by `GET /v1/admin/ui/{page}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUiPage {
    /// The page title.
    pub title: String,
    /// The root widgets.
    pub widgets: Vec<Value>,
    /// Optional header actions.
    #[serde(default)]
    pub actions: Vec<Value>,
}

impl AdminUiPage {
    /// Start a page with a title.
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            widgets: Vec::new(),
            actions: Vec::new(),
        }
    }

    /// Append a widget.
    #[must_use]
    pub fn widget(mut self, widget: Value) -> Self {
        self.widgets.push(widget);
        self
    }

    /// Append a text card.
    #[must_use]
    pub fn card(self, title: &str, body: &str) -> Self {
        self.widget(card_widget(title, body))
    }

    /// Append a data table for a resource.
    #[must_use]
    pub fn resource(self, resource: &Resource) -> Self {
        self.widget(resource.to_widget())
    }

    /// Append a policy editor link action.
    #[must_use]
    pub fn policy_link(mut self) -> Self {
        self.actions.push(serde_json::json!({
            "label": "Policy",
            "action_type": "link",
            "route": "policy-sets",
            "icon": "0xe1a5",
        }));
        self
    }
}

/// A simple text card widget.
#[must_use]
pub fn card_widget(title: &str, body: &str) -> Value {
    serde_json::json!({
        "type": "Card",
        "title": title,
        "subtitle": null,
        "children": [{
            "type": "Text",
            "text": body,
            "text_type": "body",
            "align": "left",
        }],
        "actions": [],
    })
}

/// The response envelope for `GET /v1/admin/ui/{page}`.
#[must_use]
pub fn page_response(page: AdminUiPage) -> Value {
    serde_json::json!({
        "response_type": "page",
        "page": page,
    })
}

/// The rows envelope for `GET /v1/admin/{resource}`.
#[must_use]
pub fn rows_response(rows: Vec<Value>) -> Value {
    serde_json::json!({ "data": rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_and_rows_envelopes_match_renderer_contract() {
        let resource = Resource::new("simulators", "Simulators", "/v1/admin/simulators")
            .column("simulator", "Simulator", 180.0)
            .column("enabled", "Enabled", 90.0)
            .empty("No simulators", "Enable a simulator to begin.");
        let page = AdminUiPage::new("Simul8").resource(&resource).policy_link();
        let value = page_response(page);
        assert_eq!(value["response_type"], "page");
        assert_eq!(value["page"]["widgets"][0]["type"], "DataTable");
        assert_eq!(value["page"]["widgets"][0]["data_endpoint"], "/v1/admin/simulators");

        let rows = rows_response(vec![serde_json::json!({"simulator": "iso8583", "enabled": true})]);
        assert_eq!(rows["data"][0]["simulator"], "iso8583");
    }
}
