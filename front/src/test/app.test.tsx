import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";

afterEach(cleanup);

describe("App (mock)", () => {
  it("bannière mock, chain id lu, seed générée → clé et pkHash affichés", async () => {
    render(<App backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }} />);
    expect(screen.getByText(/Mock mode/)).toBeTruthy();
    await waitFor(() => expect(screen.getByText("Chain id").nextSibling?.textContent).toMatch(/^\d+$/));
    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    fireEvent.click(screen.getByRole("button", { name: "Use this seed phrase" }));
    await screen.findByText("pkHash");
    expect(screen.getByText(/38,112 bytes/)).toBeTruthy();
    expect(screen.getByText(/Devnet only: the seed phrase/)).toBeTruthy();
    expect(screen.getByText("m/44'/60'/0'/0/0", { selector: "td" })).toBeTruthy(); // HybridSigner path
  });

  it("onglets : Wallet par défaut, Network & contracts et Ledger apps à part", async () => {
    render(<App backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }} />);
    const wallet = screen.getByText("Post-quantum signer").closest("div[hidden], div")!;
    expect(screen.getByRole("link", { name: "Wallet" }).getAttribute("aria-current")).toBe("page");
    expect((screen.getByText("Network & contracts", { selector: "h2" }).closest("div") as HTMLElement).hidden).toBe(true);
    fireEvent.click(screen.getByRole("link", { name: "Network & contracts" }));
    expect((screen.getByText("Network & contracts", { selector: "h2" }).closest("div") as HTMLElement).hidden).toBe(false);
    expect((wallet as HTMLElement).closest("div[hidden]")).toBeTruthy();
    expect(screen.getByRole("radio", { name: /Default/ })).toHaveProperty("checked", true);
  });
});
