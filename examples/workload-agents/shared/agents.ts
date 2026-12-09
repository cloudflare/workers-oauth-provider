/**
 * Naming an agent. A subject is only unique within its issuer (draft §5.1), so anything that decides
 * what an agent may do names it by both, never by the subject alone: two trusted issuers may each
 * have an agent with the same subject. If you register several tenants of one shared issuer, add the
 * tenant too; the library's `agent.userId` covers all three.
 */
export interface AgentRef {
  /** The agent's Workload Identity Provider: the grant's `iss`. */
  issuer: string;
  /** The agent within that issuer: the grant's `sub`. */
  subject: string;
}

/** A storage key for one agent. */
export const agentKey = (agent: AgentRef): string => JSON.stringify([agent.issuer, agent.subject]);

/** Whether two references name the same agent. */
export const sameAgent = (a: AgentRef, b: AgentRef): boolean => a.issuer === b.issuer && a.subject === b.subject;
