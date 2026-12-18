import { expect, test } from '@playwright/test'

test.describe('RouteSight Web UI E2E Smoke Suite', () => {
  test('navigates all views with zero uncaught errors, history back/forward, and Probe Studio exit', async ({
    page,
  }) => {
    const pageErrors: string[] = []
    page.on('pageerror', (err) => pageErrors.push(err.message))

    // 1. Overview loads with live embedded demo CP data and interactive help tooltips work.
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    await expect(page.getByText('Fleet Measurement Plan')).toBeVisible()
    await expect(page.getByText('iad-core-01')).toBeVisible()
    await page.getByLabel('Help').first().hover()
    await expect(page.getByRole('tooltip')).toBeVisible()

    const nav = page.locator('nav')

    // 2. Navigate to Probe Studio (regression test for previous navigation-freeze bug).
    await nav.getByRole('link', { name: /Probe Studio/ }).click()
    await expect(page).toHaveURL(/\/studio\/probes/)
    await expect(page.getByText('icmp_baseline').first()).toBeVisible()

    // Select UDP two-way probe and verify full API features (Payload Bytes & DF) are exposed.
    await page.getByRole('button', { name: /udp_owd_mesh/ }).click()
    await expect(page.getByText('Payload Bytes (Dummy Padding)')).toBeVisible()
    await expect(page.getByText("Set Don't Fragment (DF)")).toBeVisible()

    // Switch to Triggers sub-tab inside Probe Studio and confirm DAG + trigger count/interval controls render.
    await page.getByRole('link', { name: /Triggers/ }).click()
    await expect(page).toHaveURL(/\/studio\/triggers/)
    await expect(page.getByRole('heading', { name: 'Trigger: icmp_loss_to_path' })).toBeVisible()
    await expect(page.getByText('Fire Count')).toBeVisible()
    await expect(page.getByText('Fire Interval')).toBeVisible()

    // Navigate cleanly OUT of Probe Studio to bbolt Inspector (proves no render-loop freeze).
    await nav.getByRole('link', { name: /bbolt Inspector/ }).click()
    await expect(page).toHaveURL(/\/store\/buckets/)
    await expect(page.getByText(/All \d+ bbolt Buckets/)).toBeVisible()

    // Browser Back/Forward history must work cleanly.
    await page.goBack()
    await expect(page).toHaveURL(/\/studio\/triggers/)
    await page.goForward()
    await expect(page).toHaveURL(/\/store\/buckets/)

    // 3. Visit Fleet, YAML Editors, Keys & Egress, Audit, and Telemetry.
    await nav.getByRole('link', { name: /Fleet & Bundles/ }).click()
    await expect(page).toHaveURL(/\/fleet/)
    await expect(page.getByText('iad-core-01')).toBeVisible()

    await nav.getByRole('link', { name: /YAML Editors/ }).click()
    await expect(page).toHaveURL(/\/config\/mesh/)
    await expect(page.getByRole('heading', { name: 'MeshConfig YAML' })).toBeVisible()

    await nav.getByRole('link', { name: /Keys & Egress/ }).click()
    await expect(page).toHaveURL(/\/security\/psks/)
    await expect(page.getByText('Zero-Downtime PSK Rotation')).toBeVisible()

    await nav.getByRole('link', { name: /Audit & Telemetry/ }).click()
    await expect(page).toHaveURL(/\/audit/)
    await expect(page.getByText('Immutable Control Plane Audit Log')).toBeVisible()

    await page.getByRole('link', { name: /Live Telemetry/ }).click()
    await expect(page).toHaveURL(/\/telemetry/)
    await expect(page.getByText(/VictoriaMetrics/).first()).toBeVisible()

    expect(pageErrors, `unexpected page errors: ${pageErrors.join('; ')}`).toEqual([])
  })

  test('bbolt Inspector shows all buckets, redacts PSK ciphertext, and supports global search', async ({
    page,
  }) => {
    const pageErrors: string[] = []
    page.on('pageerror', (err) => pageErrors.push(err.message))

    await page.goto('/store/buckets')
    await expect(page.getByText('state.db Size')).toBeVisible()

    // Inspect PSK bucket and confirm ciphertext redaction warning renders.
    await page.getByRole('link', { name: /psks/ }).first().click()
    await expect(page).toHaveURL(/\/store\/buckets\/psks/)
    await expect(
      page.getByText(/AES-256-GCM PSK ciphertext is strictly redacted/)
    ).toBeVisible()

    // Cross-bucket global search jumps directly to a matching key.
    const globalSearch = page.getByPlaceholder(/Search across all \d+ buckets\.\.\./)
    await globalSearch.fill('iad-core-01')
    await expect(page.getByText(/Global bbolt Search/)).toBeVisible()
    await page
      .locator('button', { hasText: 'iad-core-01' })
      .first()
      .click()
    await expect(page).toHaveURL(/key=/)

    // Sub-tabs (Registry & Runtime, Local Revocations) render cleanly even when empty.
    await page.getByRole('link', { name: /Registry & Runtime/ }).click()
    await expect(page).toHaveURL(/\/store\/agents/)
    await expect(page.getByText('agent_registry (Replicated)')).toBeVisible()

    await page.getByRole('link', { name: /Local Revocations/ }).click()
    await expect(page).toHaveURL(/\/store\/revocations/)
    await expect(page.getByText('Revoke Client Certificate')).toBeVisible()

    expect(pageErrors).toEqual([])
  })

  test('Cmd+K Quick Jump opens an agent bundle drawer, Egress Explainer & PSK rotation work live', async ({
    page,
  }) => {
    const pageErrors: string[] = []
    page.on('pageerror', (err) => pageErrors.push(err.message))

    // Cold-load Overview and open Quick Jump directly (verifying palette loads agents on demand).
    await page.goto('/')
    await page.getByRole('button', { name: /Quick Jump/ }).click()
    const palInput = page.getByPlaceholder('Jump to view, bbolt bucket, or fleet agent...')
    await expect(palInput).toBeVisible()
    await palInput.fill('iad-core-01')
    await expect(page.getByRole('button', { name: /iad-core-01/ })).toBeVisible()
    await palInput.press('Enter')

    await expect(page).toHaveURL(/\/fleet\/iad-core-01/)
    await expect(page.getByText('AgentBundle — iad-core-01')).toBeVisible()

    // Egress Explainer evaluates IPv4 & IPv4-mapped metadata IP live against CP policy.
    await page.goto('/security/egress')
    await page.getByRole('button', { name: /Evaluate Against Live CP Policy/ }).click()
    await expect(page.getByText('169.254.169.254').first()).toBeVisible()
    await expect(page.getByText('Layer 1').first()).toBeVisible()

    // Host Policy displays structured principal binding cards.
    await page.goto('/security/host-policy')
    await expect(page.getByText('Admins (read/write)')).toBeVisible()
    await expect(page.getByText('Operators (read-only UI / CLI)')).toBeVisible()

    // Live zero-downtime PSK rotation commits to CP and shows success toast.
    await page.goto('/security/psks')
    await page.getByPlaceholder('e.g. quarterly key rotation').fill('playwright e2e rotation')
    await page.getByRole('button', { name: /Rotate Primary PSK/ }).click()
    await expect(page.getByText(/Rotated PSK -> new primary key/)).toBeVisible()

    expect(pageErrors).toEqual([])
  })
})
