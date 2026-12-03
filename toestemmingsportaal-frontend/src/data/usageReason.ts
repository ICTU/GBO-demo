import type { ConsentUse, UseActivity } from '../api/portalClient'

// The activities of one organisation within a use.
export type OrganisationActivities = {
  organisation: string
  role: UseActivity['role']
  activities: UseActivity[]
}

// groupByOrganisation keeps the register's order: the service provider
// first, then the source. The register already groups; this only splits.
export function groupByOrganisation(activities: UseActivity[]): OrganisationActivities[] {
  const groups: OrganisationActivities[] = []
  for (const activity of activities) {
    const last = groups[groups.length - 1]
    if (last && last.organisation === activity.organisation) {
      last.activities.push(activity)
    } else {
      groups.push({ organisation: activity.organisation, role: activity.role, activities: [activity] })
    }
  }
  return groups
}

// The name of what the service provider did, for the line of a use. Null
// when its logbook could not be read or its activity not described.
export function serviceProviderActivityName(use: ConsentUse): string | null {
  const activity = (use.activities ?? []).find((a) => a.role === 'dienstverlener' && a.name)
  return activity ? activity.name : null
}

// What the citizen is told when not all of the reason could be fetched.
// Null when nothing is missing.
export function reasonNotice(use: ConsentUse): string | null {
  if (!use.notices || use.notices.length === 0) return null
  const described = (use.activities ?? []).some((a) => a.name)
  return described
    ? 'Een deel van de reden van dit gebruik kan nu niet worden opgehaald.'
    : 'De reden van dit gebruik kan nu niet worden opgehaald.'
}
