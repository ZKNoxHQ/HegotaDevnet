import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { mockFrametx } from "../lib/mock/frametx";
import { mockSdk } from "../lib/mock/sdk";

afterEach(cleanup);

describe("App (mock)", () => {
  it("bannière mock, chain id lu, seed générée → clé et pkHash affichés", async () => {
    render(<App backend={{ mock: true, mockReason: "test", sdk: mockSdk, frametx: mockFrametx }} />);
    expect(screen.getByText(/Mock mode/)).toBeTruthy();
    await screen.findByText(/\(0x[0-9a-f]+\)/);
    fireEvent.click(screen.getByRole("button", { name: "Generate" }));
    fireEvent.click(screen.getByRole("button", { name: "Use this seed" }));
    await screen.findByText("pkHash");
    expect(screen.getByText(/38,112 bytes/)).toBeTruthy();
    expect(screen.getByText(/Devnet only/)).toBeTruthy();
  });
});
