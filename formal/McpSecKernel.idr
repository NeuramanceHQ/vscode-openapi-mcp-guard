module McpSecKernel

import McpSecCore

%default total

export
evaluateMcpPolicy : Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> String
evaluateMcpPolicy p s d b mp ms md mb =
  evaluateMcpPolicyCore
    (cast p)
    (cast s)
    (cast d)
    (cast b)
    (cast mp)
    (cast ms)
    (cast md)
    (cast mb)
