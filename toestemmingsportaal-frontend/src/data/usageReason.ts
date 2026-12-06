import type { ConsentUse, UseActivity } from '../api/portalClient'

// The activities of one organisation within a use.
export type OrganisationActivities = {
  organisation: string
  activities: UseActivity[]
}

// groupByOrganisation keeps the register's order. Today every use has one
// activity, the source's delivery; this only splits.
export function groupByOrganisation(activities: UseActivity[]): OrganisationActivities[] {
  const groups: OrganisationActivities[] = []
  for (const activity of activities) {
    const last = groups[groups.length - 1]
    if (last && last.organisation === activity.organisation) {
      last.activities.push(activity)
    } else {
      groups.push({ organisation: activity.organisation, activities: [activity] })
    }
  }
  return groups
}

// What the citizen is told when the source's reason could not be fetched.
// Null when nothing is missing. The consent's own purpose is always there.
export function reasonNotice(use: ConsentUse): string | null {
  if (!use.notices || use.notices.length === 0) return null
  return `Waarom ${use.source} de gegevens leverde, kan nu niet worden opgehaald.`
}
