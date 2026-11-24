package compobj

import (
	"io"
	"testing"
)

// TestMultipleAssignment checks a multiple assignment assigns its values as
// Lua does, all evaluated before any is assigned, which gopher-lua does not
// do for the locals: see compile.
func TestMultipleAssignment(t *testing.T) {
	src := `
local obj = { class = "massign", prefix = "OSVC_COMP_MASSIGN_" }
local function check_all()
  local a, b = 1, 2
  a, b = b, a
  if a ~= 2 or b ~= 1 then return "locals swap " .. a .. " " .. b end
  local q1, q2, q3 = 1, 2, 3
  q1, q2, q3 = 9, q1, q2
  if q1 ~= 9 or q2 ~= 1 or q3 ~= 2 then return "locals shift " .. q1 .. q2 .. q3 end
  local t = { 1, 2 }
  local i = 1
  i, t[i] = 2, "x"
  if i ~= 2 then return "index " .. i end
  local x, y = 1, 2
  local function g() x, y = y, x end
  g()
  if x ~= 2 or y ~= 1 then return "upvalues" end
  local function f() return 5, 6, 7 end
  local m, n, o = 0, 0, 0
  m, n, o = f()
  if m ~= 5 or n ~= 6 or o ~= 7 then return "call" end
  m, n, o = 1
  if m ~= 1 or n ~= nil or o ~= nil then return "nils" end
  m, n = 3, 4, f()
  if m ~= 3 or n ~= 4 then return "extra" end
  for k = 1, 2 do
    local u, v = k, -k
    u, v = v, u
    if u ~= -k or v ~= k then return "in a loop" end
  end
  local h = { [1] = function() local p, r = "p", "r"; p, r = r, p; return p .. r end }
  if h[1]() ~= "rp" then return "in a table function" end
end
function obj.check(rule)
  local err = check_all()
  if err ~= nil then
    log.err(err)
    return NOK
  end
  return OK
end
obj.tests = { { name = "assignments", rule = {}, want = OK } }
return obj
`
	results, err := RunTests(t.Context(), "massign.lua", []byte(src), Builtin)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range results {
		if !r.OK {
			t.Errorf("%s: %v %s", r.Name, r.Failures, r.Output)
		}
	}
	e := &Engine{Host: NewMockHost(), Classes: Builtin, Out: io.Discard, Err: io.Discard}
	if _, err := Load("bad.lua", []byte("x = = 1"), e.Classes); err == nil {
		t.Error("a syntax error loads")
	}
}
