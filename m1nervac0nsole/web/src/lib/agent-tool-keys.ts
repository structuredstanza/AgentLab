// Tool keys whose UI binding depends on a global gate or on what the tool is
// allowed to do. Kept in one place so the agent editor and the toolbox drawer
// cannot drift; the backend seeds the same names.
export const TRAFFIC_TOOL_KEYS: Record<string, true> = {
  traffic_search: true,
  traffic_get: true,
  traffic_messages: true,
};

// knowledge_lookup is read-only and seeded to the planner and worker; it needs
// no capture switch, so it is only labelled, never gated.
export const KNOWLEDGE_TOOL_KEYS: Record<string, true> = {
  knowledge_lookup: true,
};
