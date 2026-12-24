import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Modal } from '../design-system'
import {
  patchSection,
  isContentHashMismatch,
  isSectionPatchError,
  SectionPatchError,
  type PatchSectionResponse,
} from '../api/documentSections'
import { fetchDocumentRecord } from '../api/client'
import { storedSectionText, type DocumentSection } from '../utils/documentSections'
import { getViewingUserSub } from '../utils/viewerIdentity'
import { SectionConflictView } from './SectionConflictView'
import './documentSections.css'
import './recordDetailHub.css'

export interface SectionEditorProps {
  documentId: string
  projectId: string
  section: DocumentSection
  /** content_hash captured when the editor opened (AC-2: "if_match captured
   *  at load"). Refreshed internally only from this editor's own successful
   *  save responses — never silently updated from background refreshes
   *  while the editor is open (AC-4). */
  ifMatch: string
  /** True when a live-update event touched this section while the editor is
   *  open — surfaces an informational banner only (AC-4: if_match itself is
   *  not touched by it). */
  liveChanged: boolean
  onClose: () => void
  onSaved: (response: PatchSectionResponse) => void
}

interface ConflictState {
  currentText: string
  currentContentHash: string
}

function readableSectionError(err: SectionPatchError): string {
  if (err.code === 'ANCHOR_NOT_FOUND') {
    return 'This section could not be found in the current document (it may have been renamed or removed). Close the editor and reload.'
  }
  if (err.code === 'ANCHOR_AMBIGUOUS') {
    const candidates = err.details.candidates
    const count = Array.isArray(candidates) ? candidates.length : undefined
    return `This section's anchor matches multiple locations${count ? ` (${count})` : ''}. Close the editor and reload to retry.`
  }
  return err.message || `Save failed (${err.code}).`
}

const NOT_SENT =
  'Nothing was saved: the text you opened is not the text stored for this section. Copy your edit, close the editor and reload.'

interface StoredDocument {
  content?: string
  content_hash?: string
}

export function SectionEditor({
  documentId,
  projectId,
  section,
  ifMatch: ifMatchInitial,
  liveChanged,
  onClose,
  onSaved,
}: SectionEditorProps) {
  const [draft, setDraft] = useState(section.body)
  // The stored text this edit replaces, as the user saw it.
  const [replaces, setReplaces] = useState(section.body)
  const [includeHeading, setIncludeHeading] = useState(false)
  const [rebaseHeadings, setRebaseHeadings] = useState(true)
  const [ifMatch, setIfMatch] = useState(ifMatchInitial)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState<ConflictState | null>(null)
  const [loadingConflict, setLoadingConflict] = useState(false)

  const anchor = section.entry.block_id
    ? { block_id: section.entry.block_id }
    : { heading_path: section.entry.heading_path, ordinal: section.entry.ordinal }

  const saveMutation = useMutation({
    mutationFn: async () => {
      // ENC-ISS-A04: never send in doubt. What this anchor holds at if_match
      // must be the text the user opened.
      const stored = await fetchDocumentRecord<StoredDocument>(documentId)
      if (stored.content_hash && stored.content_hash !== ifMatch) {
        throw new SectionPatchError(412, 'CONTENT_HASH_MISMATCH', 'The document changed.')
      }
      if (!stored.content_hash || storedSectionText(stored.content ?? '', anchor) !== replaces) {
        throw new Error(NOT_SENT)
      }
      return patchSection(documentId, {
        document_id: documentId,
        project_id: projectId,
        anchor,
        op: 'replace',
        body: draft,
        if_match: ifMatch,
        include_heading: includeHeading,
        rebase_headings: rebaseHeadings,
        caused_by: getViewingUserSub(),
      })
    },
    onSuccess: (response) => {
      setIfMatch(response.content_hash)
      onSaved(response)
    },
    onError: (err: unknown) => {
      if (isContentHashMismatch(err)) {
        void loadConflictState()
        return
      }
      setError(
        isSectionPatchError(err)
          ? readableSectionError(err)
          : err instanceof Error
            ? err.message
            : 'Save failed.',
      )
    },
  })

  async function loadConflictState() {
    setLoadingConflict(true)
    try {
      const doc = await fetchDocumentRecord<StoredDocument>(documentId)
      const currentText = storedSectionText(doc.content ?? '', anchor)
      if (currentText === null || !doc.content_hash) {
        setError(readableSectionError(new SectionPatchError(404, 'ANCHOR_NOT_FOUND', '')))
        return
      }
      setConflict({ currentText, currentContentHash: doc.content_hash })
    } catch {
      setError('Could not load the current version for comparison. Close and retry.')
    } finally {
      setLoadingConflict(false)
    }
  }

  function handleSave() {
    setError(null)
    saveMutation.mutate()
  }

  function handleReapply() {
    if (!conflict) return
    // "Rebase" per AC-3: keep the user's draft untouched, adopt the fresh
    // hash so a subsequent Save can succeed. No content merge happens here.
    setIfMatch(conflict.currentContentHash)
    setReplaces(conflict.currentText)
    setConflict(null)
  }

  const saving = saveMutation.isPending

  return (
    <Modal
      visible
      header={`Edit: ${section.headingText || 'Untitled section'}`}
      recordId={documentId}
      onDismiss={onClose}
      footer={
        conflict || loadingConflict ? null : (
          <>
            <button type="button" onClick={onClose} className="ev2-rdh__action ev2-rdh__modal-cancel">
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="ev2-rdh__action ev2-rdh__modal-submit"
            >
              {saving ? 'Saving…' : 'Save'}
            </button>
          </>
        )
      }
    >
      {liveChanged && !conflict && (
        <div className="ev2-docsec__editor-banner">
          <p>
            This section changed elsewhere while you were editing. Your draft is unaffected — Save
            will only fail (with a conflict view) if the stored copy no longer matches what you
            started from.
          </p>
        </div>
      )}

      {conflict ? (
        <SectionConflictView
          headingText={section.headingText}
          yourEdit={draft}
          currentStored={conflict.currentText}
          onReapply={handleReapply}
          onDiscard={onClose}
        />
      ) : loadingConflict ? (
        <p className="ev2-docsec__editor-loading">Loading current version&hellip;</p>
      ) : (
        <>
          <textarea
            rows={10}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            aria-label={`Section body for ${section.headingText || 'untitled section'}`}
            className="ev2-rdh__note-textarea ev2-docsec__editor-textarea"
            autoFocus
          />

          <details className="ev2-docsec__editor-advanced">
            <summary>Advanced</summary>
            <div className="ev2-docsec__editor-advanced-body">
              <label>
                <input
                  type="checkbox"
                  checked={includeHeading}
                  onChange={(e) => setIncludeHeading(e.target.checked)}
                />
                Include heading line in replacement body
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={rebaseHeadings}
                  onChange={(e) => setRebaseHeadings(e.target.checked)}
                />
                Rebase nested headings
              </label>
            </div>
          </details>

          {error && <p className="ev2-rdh__action-feedback is-error">{error}</p>}
        </>
      )}
    </Modal>
  )
}
