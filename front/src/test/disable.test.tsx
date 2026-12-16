import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { CONFIRM_PHRASE, DisableEcdsa } from "../components/AccountPanel";
import { DEFAULT_CONFIG } from "../config";
import { createMockChain } from "../lib/mock/chain";

afterEach(cleanup);

describe("Désactiver l'ECDSA : double confirmation", () => {
  it("n'envoie qu'après la case et la phrase exacte", async () => {
    const chain = createMockChain();
    let sent = 0;
    const real = chain.sendEvmTx.bind(chain);
    chain.sendEvmTx = (s, r) => { sent++; return real(s, r); };
    const key = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const;
    // délègue d'abord pour que disableEcdsa soit accepté par le mock
    await chain.sendEvmTx({ kind: "local", privateKey: key }, { to: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", data: "0x", delegateTo: "0x00000000000000000000000000000000000000a0" });
    sent = 0;
    let done = false;
    render(
      <DisableEcdsa
        config={DEFAULT_CONFIG}
        chain={chain}
        account={{ address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", route: "7702", eoa: { kind: "local", privateKey: key } }}
        onDone={() => { done = true; }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Désactiver l'ECDSA/ }));
    expect(screen.getAllByText(/ne pourra plus jamais signer/).length).toBeGreaterThan(0);
    const cont = screen.getByRole("button", { name: "Continuer" }) as HTMLButtonElement;
    expect(cont.disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(cont);
    const send = screen.getByRole("button", { name: /Envoyer disableEcdsa/ }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("phrase de confirmation"), { target: { value: CONFIRM_PHRASE.toLowerCase() } });
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("phrase de confirmation"), { target: { value: CONFIRM_PHRASE } });
    expect(sent).toBe(0);
    fireEvent.click(send);
    await screen.findByText(/succès/);
    expect(sent).toBe(1);
    expect(done).toBe(true);
  });
});
