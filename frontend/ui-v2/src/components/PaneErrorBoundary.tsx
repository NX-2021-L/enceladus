import { Component, type ReactNode } from 'react'

/**
 * ENC-ISS-992: keeps an error inside one pane. Without it, a record that cannot be drawn climbs to the router's own
 * boundary and replaces the whole page. Give it a `key` per record, so choosing another one starts clean.
 */
export class PaneErrorBoundary extends Component<{ fallback: ReactNode; children: ReactNode }, { failed: boolean }> {
  override state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  override render() {
    return this.state.failed ? this.props.fallback : this.props.children
  }
}
