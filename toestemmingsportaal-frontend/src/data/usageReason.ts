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
