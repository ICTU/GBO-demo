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

// The six lawful bases of AVG article 6(1), as the register names them,
// with the label a reader sees.
const GRONDSLAG_SOORTEN: Record<string, string> = {
  toestemming: 'Toestemming (AVG art. 6 lid 1 sub a)',
  overeenkomst: 'Uitvoering van een overeenkomst (AVG art. 6 lid 1 sub b)',
  wettelijke_verplichting: 'Wettelijke verplichting (AVG art. 6 lid 1 sub c)',
  vitaal_belang: 'Vitaal belang (AVG art. 6 lid 1 sub d)',
  algemeen_belang_of_openbaar_gezag: 'Algemeen belang of openbaar gezag (AVG art. 6 lid 1 sub e)',
  gerechtvaardigd_belang: 'Gerechtvaardigd belang (AVG art. 6 lid 1 sub f)',
}

// The readable label of a grondslag soort. An unknown soort shows as
// itself; an empty one gives an empty label.
export function grondslagSoortLabel(soort: string): string {
  if (!soort) return ''
  return GRONDSLAG_SOORTEN[soort] ?? soort
}
