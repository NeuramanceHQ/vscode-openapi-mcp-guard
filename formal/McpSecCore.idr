module McpSecCore

%default total

public export
securityScore : Integer -> Integer -> Integer -> Integer -> Integer
securityScore poison secrets dangerous bloat =
  let penalty = poison * 40 + secrets * 35 + dangerous * 20 + bloat * 5
      raw = 100 - penalty
  in if raw < 0 then 0 else raw

public export
scoreGrade : Integer -> String
scoreGrade s =
  if s >= 90 then "A"
  else if s >= 80 then "B"
  else if s >= 70 then "C"
  else if s >= 60 then "D"
  else "F"

public export
data McpPolicyProof :
  (poison : Integer) ->
  (secrets : Integer) ->
  (dangerous : Integer) ->
  (bloat : Integer) ->
  (maxPoison : Integer) ->
  (maxSecrets : Integer) ->
  (maxDangerous : Integer) ->
  (maxBloat : Integer) ->
  Type where
  McpFailPoison :
    (0 bad : (poison > maxPoison) = True) ->
    McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat
  McpFailSecrets :
    (0 okP : (poison > maxPoison) = False) ->
    (0 bad : (secrets > maxSecrets) = True) ->
    McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat
  McpFailDangerous :
    (0 okP : (poison > maxPoison) = False) ->
    (0 okS : (secrets > maxSecrets) = False) ->
    (0 bad : (dangerous > maxDangerous) = True) ->
    McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat
  McpFailBloat :
    (0 okP : (poison > maxPoison) = False) ->
    (0 okS : (secrets > maxSecrets) = False) ->
    (0 okD : (dangerous > maxDangerous) = False) ->
    (0 bad : (bloat > maxBloat) = True) ->
    McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat
  McpPassAll :
    (0 okP : (poison > maxPoison) = False) ->
    (0 okS : (secrets > maxSecrets) = False) ->
    (0 okD : (dangerous > maxDangerous) = False) ->
    (0 okB : (bloat > maxBloat) = False) ->
    McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat

public export
decideMcpPolicy :
  (poison : Integer) ->
  (secrets : Integer) ->
  (dangerous : Integer) ->
  (bloat : Integer) ->
  (maxPoison : Integer) ->
  (maxSecrets : Integer) ->
  (maxDangerous : Integer) ->
  (maxBloat : Integer) ->
  McpPolicyProof poison secrets dangerous bloat maxPoison maxSecrets maxDangerous maxBloat
decideMcpPolicy p s d b mp ms md mb with (p > mp) proof pBad
  decideMcpPolicy p s d b mp ms md mb | True = McpFailPoison pBad
  decideMcpPolicy p s d b mp ms md mb | False with (s > ms) proof sBad
    decideMcpPolicy p s d b mp ms md mb | False | True = McpFailSecrets pBad sBad
    decideMcpPolicy p s d b mp ms md mb | False | False with (d > md) proof dBad
      decideMcpPolicy p s d b mp ms md mb | False | False | True = McpFailDangerous pBad sBad dBad
      decideMcpPolicy p s d b mp ms md mb | False | False | False with (b > mb) proof bBad
        decideMcpPolicy p s d b mp ms md mb | False | False | False | True = McpFailBloat pBad sBad dBad bBad
        decideMcpPolicy p s d b mp ms md mb | False | False | False | False = McpPassAll pBad sBad dBad bBad

decisionCode : McpPolicyProof p s d b mp ms md mb -> (String, String)
decisionCode (McpFailPoison _) = ("FAIL", "tool_poisoning_exceeded")
decisionCode (McpFailSecrets _ _) = ("FAIL", "secret_leak_exceeded")
decisionCode (McpFailDangerous _ _ _) = ("FAIL", "dangerous_exec_exceeded")
decisionCode (McpFailBloat _ _ _ _) = ("FAIL", "schema_token_bloat_exceeded")
decisionCode (McpPassAll _ _ _ _) = ("PASS", "all_mcp_security_gates_passed")

public export
evaluateMcpPolicyCore : Integer -> Integer -> Integer -> Integer -> Integer -> Integer -> Integer -> Integer -> String
evaluateMcpPolicyCore p s d b mp ms md mb =
  let prf = decideMcpPolicy p s d b mp ms md mb
      (dec, reason) = decisionCode prf
      sc = securityScore p s d b
      gr = scoreGrade sc
  in "{\"decision\":\""
    ++ dec
    ++ "\",\"reason\":\""
    ++ reason
    ++ "\",\"score\":"
    ++ show sc
    ++ ",\"grade\":\""
    ++ gr
    ++ "\",\"poison_count\":"
    ++ show p
    ++ ",\"secret_count\":"
    ++ show s
    ++ ",\"dangerous_exec_count\":"
    ++ show d
    ++ ",\"token_bloat_count\":"
    ++ show b
    ++ ",\"proof_erased\":true,\"totality\":\"total\"}"
