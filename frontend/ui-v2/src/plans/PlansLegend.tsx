/** How to read a lane. Shared by the Plans page and a plan's own page on phones. */
export function PlansLegend() {
  return (
    <ul className="pl-legend" aria-label="How to read a lane">
      <li>
        <span className="pl-key">
          <span className="pl-c" style={{ left: '50%' }} />
        </span>
        Created
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-wait" data-open="true" style={{ left: 0, width: '100%' }} />
        </span>
        Not started, waiting for checkout
      </li>
      {/* ENC-TSK-T55 (io): bar colour is the task's status role. */}
      <li>
        <span className="pl-key">
          <span className="pl-work" data-role="active" data-open="true" style={{ left: 0, width: '100%' }} />
        </span>
        In progress
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-work" data-role="waiting" data-open="true" style={{ left: 0, width: '100%' }} />
        </span>
        In PR
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-work" data-role="caution" data-open="true" style={{ left: 0, width: '100%' }} />
        </span>
        Coding updates
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-work" data-role="done" style={{ left: 0, width: '100%' }} />
        </span>
        Checked out to closed
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-z" style={{ left: '50%' }} />
        </span>
        Closed
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-z" data-superseded="true" style={{ left: '50%' }} />
        </span>
        Superseded
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-band" style={{ left: 0, width: '100%' }} />
        </span>
        Wave window
      </li>
      <li>
        <span className="pl-key">
          <span className="pl-gap" style={{ left: 0, width: '100%', top: 0, bottom: 0 }} />
        </span>
        Folded idle gap
      </li>
    </ul>
  )
}
