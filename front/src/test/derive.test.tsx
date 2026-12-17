import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { deleteKey, deriveKey, memoryBackend } from "../lib/keystore";
import { linkUnavailable, loadLink, openLedgerTransport, storeLink } from "../lib/transport";
import { mockSdk } from "../lib/mock/sdk";
import { mockFrametx } from "../lib/mock/frametx";
import { SignerPanel } from "../components/SignerPanel";
import type { SignerInfo } from "../lib/flows";

afterEach(() => {
  cleanup();
  localStorage.clear();
});

const PHRASE = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const backend = { mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx } as const;

describe("keys derived from the seed phrase (keystore)", () => {
  it("one entry per key, counter kept across delete / derive again", async () => {
    const ks = { ...memoryBackend(), durable: true };
    const seed = new Uint8Array(48).fill(7);
    const a = await deriveKey(ks, { scheme: "ethshrincs", seed, path: "m/44'/9005'/0'/0'/0'", fresh: true });
    expect(a.status).toBe("new");
    expect(a.key.next).toBe(0);
    await ks.put({ ...a.key, next: 5 });
    const b = await deriveKey(ks, { scheme: "ethshrincs", seed, path: "m/44'/9005'/0'/0'/0'", fresh: true });
    expect(b.status).toBe("existing");
    expect(b.key.next).toBe(5);
    await deleteKey(ks, b.key);
    expect(await ks.list()).toHaveLength(0);
    const c = await deriveKey(ks, { scheme: "ethshrincs", seed, path: "m/44'/9005'/0'/0'/0'", fresh: true });
    expect(c.status).toBe("restored");
    expect(c.key.next).toBe(5); // never back to 0
    const d = await deriveKey(ks, { scheme: "shrincs", seed: new Uint8Array(48).fill(8), path: "m/44'/9005'/0'/0'/1'", fresh: false });
    expect(d.key.next).toBeNull(); // unknown history: stateless only
  });
});

describe("signer step: seed phrase, hidden path", () => {
  it("ML-DSA-65 from a phrase; the path stays in Advanced; another path gives another key", async () => {
    const infos: (SignerInfo | null)[] = [];
    render(<SignerPanel backend={backend} info={null} onChange={(i) => infos.push(i)} keyBackend={{ ...memoryBackend(), durable: true }} />);
    expect((screen.getByText(/Advanced: derivation path/).closest("details") as HTMLDetailsElement).open).toBe(false);
    fireEvent.change(screen.getByPlaceholderText("twelve english words…"), { target: { value: PHRASE } });
    fireEvent.click(screen.getByRole("button", { name: "Use this seed phrase" }));
    await waitFor(() => expect(infos.at(-1)?.pkHash).toBeTruthy());
    const first = infos.at(-1)!;
    expect(first.path).toBe("m/44'/60'/0'/0/0");
    expect(localStorage.getItem("pqh.secret.pqMnemonic")).toBe(PHRASE);
    fireEvent.change(screen.getByPlaceholderText("m/44'/60'/0'/0/0"), { target: { value: "m/44'/60'/0'/0/1" } });
    fireEvent.click(screen.getByRole("button", { name: "Use this seed phrase" }));
    await waitFor(() => expect(infos.at(-1)?.path).toBe("m/44'/60'/0'/0/1"));
    expect(infos.at(-1)!.pkHash).not.toBe(first.pkHash);
  });

  it("ETHSHRINCS: derive from the phrase twice = one keystore entry", async () => {
    const ks = { ...memoryBackend(), durable: true };
    render(<SignerPanel backend={backend} info={null} onChange={() => {}} keyBackend={ks} />);
    fireEvent.click(screen.getByRole("radio", { name: "ETHSHRINCS (Keccak)" }));
    fireEvent.change(screen.getByPlaceholderText("twelve english words…"), { target: { value: PHRASE } });
    const btn = await screen.findByRole("button", { name: /Derive from the seed phrase \(m\/44'\/9005'\/0'\/0'\/0'\)/ });
    fireEvent.click(btn);
    await screen.findByText(/stateless signatures only \(its counter is unknown/);
    fireEvent.click(btn);
    await screen.findByText(/already in the keystore/);
    expect(await ks.list()).toHaveLength(1);
    expect((await ks.list())[0].path).toBe("m/44'/9005'/0'/0'/0'");
  });

  it("Ledger: USB / Bluetooth choice, remembered; Bluetooth disabled without Web Bluetooth", async () => {
    const first = render(<SignerPanel backend={backend} info={null} onChange={() => {}} keyBackend={{ ...memoryBackend(), durable: true }} />);
    fireEvent.click(screen.getByRole("radio", { name: /Hardware \(Ledger\)/ }));
    expect(screen.getByRole("radio", { name: /Bluetooth/ })).toHaveProperty("disabled", true);
    first.unmount();
    Object.defineProperty(navigator, "bluetooth", { value: {}, configurable: true });
    render(<SignerPanel backend={backend} info={null} onChange={() => {}} keyBackend={{ ...memoryBackend(), durable: true }} />);
    fireEvent.click(screen.getByRole("radio", { name: /Hardware \(Ledger\)/ }));
    fireEvent.click(screen.getByRole("radio", { name: /Bluetooth/ }));
    expect(screen.getByRole("button", { name: "Connect Ledger (Bluetooth)" })).toBeTruthy();
    expect(loadLink()).toBe("ble");
    delete (navigator as unknown as Record<string, unknown>).bluetooth;
  });
});

describe("transport", () => {
  it("availability and preference", async () => {
    expect(linkUnavailable("usb", {} as Navigator)).toMatch(/WebHID/);
    expect(linkUnavailable("ble", {} as Navigator)).toMatch(/Web Bluetooth/);
    expect(linkUnavailable("ble", { bluetooth: {} } as unknown as Navigator)).toBeUndefined();
    storeLink("usb");
    expect(loadLink()).toBe("usb");
    await expect(openLedgerTransport("ble")).rejects.toThrow(/Web Bluetooth unavailable/); // jsdom has no navigator.bluetooth
  });
});
