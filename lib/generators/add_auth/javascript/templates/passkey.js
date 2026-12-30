import { Controller } from "/add_auth/stimulus.js"
import { application } from "/add_auth/application.js"
import { options, credential } from "/add_auth/codec.js"

const UNAVAILABLE = "Verification is unavailable. Try again shortly."
// The only error text shown as written: a message the server chose to send.
class ServerMessage extends Error {}

export class PasskeyController extends Controller {
  static targets = ["form", "controls", "unavailable", "status", "button"]
  static values = { optionsUrl: String, finishUrl: String, cancelUrl: { type: String, default: "/passkeys/cancel" }, mode: String, purpose: String, csrf: String, conditional: Boolean, turbo: { type: Boolean, default: true } }
  connect() {
    this.generation = (this.generation || 0) + 1
    this.active = true
    if (!window.PublicKeyCredential || !navigator.credentials || !window.isSecureContext) return
    this.controlsTarget.hidden = false
    this.unavailableTarget.hidden = true
    if (this.conditionalValue && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then(available => {
        if (available && this.active && !this.abort) this.run(true)
      }).catch(() => {})
    }
  }
  submit(event) {
    if (event.defaultPrevented) return
    event.preventDefault()
    this.run(false)
  }
  otherSubmission(event) { if (event.target !== this.formTarget) this.stop() }
  disconnect() { this.active = false; this.stop() }
  beforeCache() { this.active = false; this.stop(); this.controlsTarget.hidden = true; this.unavailableTarget.hidden = false; this.message("") }
  restore(event) { if (event.persisted) this.connect() }
  async run(conditional) {
    this.stop()
    const generation = this.generation
    this.abort = new AbortController()
    if (!conditional) { this.buttonTarget.disabled = true; this.message("Follow your browser’s passkey prompt.") }
    try {
      const form = new FormData(this.formTarget)
      const challenge = form.get("challenge_token")
      const remember = form.getAll("remember").at(-1)
      const start = await this.post(this.optionsUrlValue, { purpose: this.purposeValue || null, challenge_token: challenge }, this.abort.signal)
      this.formTarget.dispatchEvent(new CustomEvent("add_auth:proof-used"))
      if (!this.current(generation)) return
      if (start.redirect) { this.navigate(start.redirect); return }
      this.transaction = start.transaction
      const create = this.modeValue === "create"
      const request = { publicKey: options(start.publicKey, create), signal: this.abort.signal }
      if (conditional) request.mediation = "conditional"
      const proof = await navigator.credentials[create ? "create" : "get"](request)
      if (!this.current(generation)) return
      const result = await this.post(this.finishUrlValue, { transaction: this.transaction, credential: credential(proof), remember }, this.abort.signal)
      if (!this.current(generation)) return
      this.transaction = null
      this.navigate(result.redirect)
    } catch (error) {
      if (this.current(generation) && error.name !== "AbortError") {
        this.message(error.name === "NotAllowedError" ? "No change was made. Try again, use another passkey, or choose an allowed recovery method."
          : error instanceof ServerMessage ? error.message : UNAVAILABLE)
        if (!conditional) this.statusTarget.focus()
      }
    } finally {
      if (this.current(generation)) { this.buttonTarget.disabled = false; this.stop() }
    }
  }
  async post(path, body, signal) {
    const response = await fetch(path, { method: "POST", credentials: "same-origin", signal,
      headers: { "Content-Type": "application/json", "Accept": "application/json", "X-CSRF-Token": this.csrfValue }, body: JSON.stringify(body) })
    // A signed-out or stale page answers with HTML, not JSON.
    const value = await response.json().catch(() => null)
    if (!value || typeof value !== "object") throw new ServerMessage(UNAVAILABLE)
    if (!response.ok && !value.redirect) throw new ServerMessage(typeof value.error === "string" ? value.error : UNAVAILABLE)
    return value
  }
  stop() {
    this.generation += 1
    this.abort?.abort()
    this.abort = null
    if (this.transaction) {
      fetch(this.cancelUrlValue, { method: "POST", credentials: "same-origin", keepalive: true,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": this.csrfValue },
        body: JSON.stringify({ transaction: this.transaction }) }).catch(() => {})
      this.transaction = null
    }
    if (this.hasButtonTarget) this.buttonTarget.disabled = false
  }
  current(generation) { return this.active && this.element.isConnected && this.generation === generation }
  message(text) { this.statusTarget.textContent = text; this.statusTarget.hidden = !text }
  navigate(path) { if (path) (this.turboValue && window.Turbo) ? window.Turbo.visit(path) : window.location.assign(path) }
}
application.register("add-auth-passkey", PasskeyController)
