// The one place that sends Cargo Documents data, and only to the seller's own account.
import { api } from './api'
import { onSignOut } from './auth'
import { blankBook, readBook } from './cargoDocs'
import { CargoSync } from './cargoSync'

export const cargo = new CargoSync({
  load: () => api.get('/cargo-documents').then(r => r.data),
  save: body => api.put('/cargo-documents', body).then(r => r.data),
  read: readBook,
  blank: blankBook,
})
onSignOut(cargo.leave)
