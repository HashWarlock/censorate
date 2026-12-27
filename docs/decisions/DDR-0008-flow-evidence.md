# Explain one exchange at a time

A single TCP connection may carry independent requests and interim responses. Assigning one failure to every frame would mislead an operator who selected an earlier successful request. Use the decoder's explicit request references and validate that the operation, direction, protocol layer and flow agree. Prefer a final reply over an interim status. For a flow query, rank candidates and cite one anchor. Keep the other exchanges visible in capture order.

[[component:Viewer]] and [[component:Packet graph]] apply the same reviewed [rule table](../flow-rules.json). They run in separate environments and are checked against each other on identical [[data:Event]] inputs. The table supplies fixed conclusions, uncertainty and matching requirements. The decoder classifies HTTP status ranges before redaction. Packet strings never decide which rule is applied. See [[rule:evidence]].

Keep a possible DNS association outside the evidence chain of a TCP refusal. Show missing contributors and withhold a definitive outcome. Keep a protected record or an unsupported operation inconclusive. The interval between two frame observations is a local measurement, with no attribution to a remote component. An [[data:Investigation snapshot]] has no timing data.

The two read-only queries accept existing identifiers under [[rule:mcp-contract]]. They cannot extend capture retention or change the source. Agents can query one exchange without fetching endpoints, paths or raw traffic.
