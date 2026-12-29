/// <reference types="vite/client" />

interface Window {
  __GBO_RUNTIME_CONFIG__?: {
    jaegerPublicUrl?: string
    grafanaPublicUrl?: string
    ownIssuerPublicUrl?: string
  }
}
