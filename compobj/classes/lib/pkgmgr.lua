-- pkgmgr: the family of the distribution of the host and its package
-- manager, as the package class tells them: the vendor the collector knows,
-- or the ID and ID_LIKE of /etc/os-release.
local text = require("text")

local pkgmgr = {}

-- The distributions, by the vendor the collector knows (lower case) or the
-- ID and ID_LIKE of /etc/os-release.
local FAMILIES = {
  ubuntu = "debian", debian = "debian",
  ["red hat"] = "redhat", redhat = "redhat", centos = "redhat", oracle = "redhat",
  rhel = "redhat", fedora = "redhat", rocky = "redhat", almalinux = "redhat", ol = "redhat",
  suse = "suse", sles = "suse", opensuse = "suse", ["opensuse-leap"] = "suse", ["opensuse-tumbleweed"] = "suse",
  alpine = "alpine",
}

local function lower_env(name)
  local v = sys.getenv(name)
  if v == nil or v == "" then return nil end
  return v:lower()
end

-- family returns the family of the distribution: debian, redhat, suse or
-- alpine; nil and why not.
function pkgmgr.family()
  local os_name = lower_env("OSVC_COMP_NODES_OS_NAME") or sys.os
  if os_name ~= "linux" then return nil, "unsupported os" end
  local vendor = lower_env("OSVC_COMP_NODES_OS_VENDOR")
  local candidates = { vendor }
  local release = sys.os_release()
  if release.ID ~= nil then candidates[#candidates + 1] = release.ID:lower() end
  for _, w in ipairs(text.split((release.ID_LIKE or ""):lower())) do candidates[#candidates + 1] = w end
  for _, v in ipairs(candidates) do
    if FAMILIES[v] ~= nil then return FAMILIES[v] end
  end
  if vendor == nil then return nil, "unknown distribution: no OSVC_COMP_NODES_OS_VENDOR env var, no known ID in /etc/os-release" end
  return nil, "unsupported distribution " .. vendor
end

-- manager returns the package manager of the family found on the host:
-- apt, dnf, yum, zypper or apk; nil when none.
function pkgmgr.manager(family)
  if family == "debian" and cmd.which("apt-get") then return "apt" end
  if family == "redhat" and cmd.which("dnf") then return "dnf" end
  if family == "redhat" and cmd.which("yum") then return "yum" end
  if family == "suse" and cmd.which("zypper") then return "zypper" end
  if family == "alpine" and cmd.which("apk") then return "apk" end
  return nil
end

return pkgmgr
