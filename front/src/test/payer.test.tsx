import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { PayerContext } from "../components/common";
import { PayerPicker } from "../components/Wallet";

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
});
