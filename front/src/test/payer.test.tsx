import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { PayerContext } from "../components/common";
import { PayerPicker, SponsorPicker } from "../components/Wallet";
import { privateKeyToAccount } from "viem/accounts";

afterEach(cleanup);

const PAYER = { kind: "local", privateKey: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" } as const;

describe("gas payer", () => {
  it("the gas payer is entered once and shared", () => {
    let set: unknown = null;
    render(
      <PayerContext.Provider value={{ payer: null, setPayer: (s) => (set = s) }}>
        <PayerPicker role="Sponsor" localOnly />
      </PayerContext.Provider>,
    );
    fireEvent.change(screen.getByPlaceholderText("0x… or 12 words"), { target: { value: PAYER.privateKey } });
    expect(set).toEqual({ ...PAYER, source: "imported" });
  });

  it("the sponsor is the session wallet (funder / deployer) by default", () => {
    render(
      <PayerContext.Provider value={{ payer: PAYER, setPayer: () => {}, sponsorOverride: null, setSponsorOverride: () => {} }}>
        <SponsorPicker />
      </PayerContext.Provider>,
    );
    const addr = privateKeyToAccount(PAYER.privateKey).address;
    expect(screen.getByText(addr)).toBeTruthy();
    expect(screen.getByText(/same EOA as the funder \/ deployer/)).toBeTruthy();
    // the distinct sponsor stays folded under Advanced
    expect(screen.getByText("Advanced: distinct sponsor EOA").closest("details")?.open).toBe(false);
  });

  it("a distinct sponsor EOA can be set under Advanced without changing the session wallet", () => {
    const OTHER = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
    let override: unknown = null;
    let payerSet = false;
    render(
      <PayerContext.Provider value={{ payer: PAYER, setPayer: () => (payerSet = true), sponsorOverride: null, setSponsorOverride: (s) => (override = s) }}>
        <SponsorPicker />
      </PayerContext.Provider>,
    );
    fireEvent.change(screen.getByPlaceholderText("0x…"), { target: { value: OTHER } });
    fireEvent.click(screen.getByText("Use as sponsor"));
    expect(override).toEqual({ kind: "local", privateKey: OTHER });
    expect(payerSet).toBe(false);
  });

  it("a distinct sponsor is shown and can be dropped", () => {
    const OTHER = { kind: "local", privateKey: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" } as const;
    let override: unknown = OTHER;
    render(
      <PayerContext.Provider value={{ payer: PAYER, setPayer: () => {}, sponsorOverride: OTHER, setSponsorOverride: (s) => (override = s) }}>
        <SponsorPicker />
      </PayerContext.Provider>,
    );
    expect(screen.getByText(privateKeyToAccount(OTHER.privateKey).address)).toBeTruthy();
    fireEvent.click(screen.getByText("use the session wallet again"));
    expect(override).toBeNull();
  });
});
