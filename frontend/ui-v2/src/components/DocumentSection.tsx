import { MarkdownContent } from './MarkdownContent'
import { TextWithIds } from './TextWithIds'
import { splitHeadingAnchor } from '../utils/documentSections'
import type { DocumentSection as DocumentSectionModel } from '../utils/documentSections'
import './documentSections.css'

interface DocumentSectionProps {
  section: DocumentSectionModel
  projectId?: string
  changed: boolean
  onEdit: () => void
  onAcknowledgeChange: () => void
}

/**
 * ENC-TSK-P92 (AC-1/AC-2/AC-4, ports ENC-TSK-P80): one rendered section,
 * keyed by block_id (or the derived slug) as its DOM id so deep links /
 * outline navigation land here, with an edit affordance and a "changed"
 * banner for live updates.
 */
export function DocumentSection({
  section,
  projectId,
  changed,
  onEdit,
  onAcknowledgeChange,
}: DocumentSectionProps) {
  const { title, anchor } = splitHeadingAnchor(section.headingText)
  return (
    <div id={section.key} className="ev2-docsec__section" data-testid={`document-section-${section.key}`}>
      <div className="ev2-docsec__section-head">
        <h3 className="ev2-docsec__section-title" id={anchor === section.key ? undefined : anchor}>
          <TextWithIds text={title || 'Untitled section'} links />
        </h3>
        <div className="ev2-docsec__section-actions">
          {changed && (
            <button type="button" onClick={onAcknowledgeChange} className="ev2-docsec__badge">
              Updated
            </button>
          )}
          {!section.unmatched && !section.readOnly && (
            <button
              type="button"
              onClick={onEdit}
              aria-label={`Edit section ${title || 'untitled'}`}
              className="ev2-docsec__edit-btn"
            >
              Edit
            </button>
          )}
        </div>
      </div>
      {section.unmatched ? (
        <p className="ev2-docsec__empty">
          The text of this section could not be matched. Read it in the full text below.
        </p>
      ) : section.body ? (
        <MarkdownContent text={section.body} projectId={projectId} />
      ) : section.readOnly ? null : (
        <p className="ev2-docsec__empty">Empty section.</p>
      )}
    </div>
  )
}
