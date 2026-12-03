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
