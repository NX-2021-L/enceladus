import { useNavigate } from '@tanstack/react-router'
import { BreadcrumbGroup } from '../design-system'
import { CopyIdButton } from './CopyIdButton'
import { loadFeedReturnSearch } from '../search/feedUrl'
import { usePhoneShell } from '../shell/phoneShell'

export function RecordDetailBreadcrumbs({ recordId }: { recordId: string }) {
  const navigate = useNavigate()
  // Board E5: on phones the bubble holds back and copy, so the page starts with the record itself.
  const phone = usePhoneShell()
  if (phone) return null

  return (
    <nav style={{ display: 'flex', alignItems: 'center', marginBottom: 'var(--space-5)' }}>
      <BreadcrumbGroup
        items={[
          { text: 'Feed', href: '/feed' },
          { text: recordId },
        ]}
        onFollow={(event) => {
          if (event.detail.item.text !== 'Feed') return
          navigate({ to: '/feed', search: loadFeedReturnSearch() })
        }}
      />
      <CopyIdButton id={recordId} />
    </nav>
  )
}
