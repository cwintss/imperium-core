-- SPDX-License-Identifier: MPL-2.0
-- Ephemeral connection tracking. Engine identity is not application authentication.
local Session = {}
local localLifetime = 0
function Session.ReserveEpoch(server)
    local value = server.GetValue("_IMPERIUM_SESSION_EPOCH_V1", 0)
    assert(type(value)=="number" and value>=0 and value<9007199254740991 and value%1==0, "invalid Session epoch")
    local epoch = math.tointeger(value)+1
    server.SetValue("_IMPERIUM_SESSION_EPOCH_V1", epoch, false)
    return epoch
end
local function key(p) return type(p)=="table" or type(p)=="userdata" end
function Session.new(isRunning, report, epoch)
    local alive, serial = true, 0
    localLifetime=localLifetime+1
    if epoch~=nil then assert(math.type(epoch)=="integer" and epoch>0, "invalid Session epoch") end
    local prefix=epoch and ("E"..epoch) or ("L"..localLifetime)
    local records, byPlayer, accounts, reservations = {}, {}, {}, {}
    local disconnects, cleanups, ignoredDestroy = 0, 0, 0
    local unprovenPlayers=setmetatable({}, {__mode="k"})
    local closed=setmetatable({}, {__mode="k"})
    local function available() return alive and isRunning() end
    local function note(code) if report then pcall(report,code) end end
    local function snapshot(rec)
        return {id=rec.id,state=rec.state,client_ready=rec.client_ready,conflict=rec.state=="CONFLICT"}
    end
    local view = {}
    function view.Get(id)
        if not available() then return nil,"SESSION_UNAVAILABLE" end
        if type(id)~="string" then return nil,"INVALID_SESSION_ID" end
        local rec=records[id];if not rec then return nil,"SESSION_NOT_FOUND" end
        return snapshot(rec)
    end
    function view.Count()
        if not available() then return nil,"SESSION_UNAVAILABLE" end
        local count=0;for _ in pairs(records) do count=count+1 end;return count
    end
    -- Aggregate observations, not proof that a particular Player is disconnected.
    function view.GetDiagnostics()
        if not available() then return nil,"SESSION_UNAVAILABLE" end
        local tracked,conflicts,reserved,unowned=0,0,0,0
        for _,rec in pairs(records) do
            tracked=tracked+1
            if rec.state=="CONFLICT" then conflicts=conflicts+1 end
        end
        for account in pairs(reservations) do
            reserved=reserved+1
            if not accounts[account] then unowned=unowned+1 end
        end
        return {tracked=tracked,conflicts=conflicts,reserved_accounts=reserved,
            unowned_reserved_accounts=unowned,disconnect_notifications=disconnects,
            exact_destroy_cleanups=cleanups,unmatched_destroy_notifications=ignoredDestroy,
            disconnect_correlation="UNAVAILABLE"}
    end
    local readonly=setmetatable({}, {__index=view,__newindex=function()error("Session view is read-only",2)end,__metatable=false})
    local service={View=readonly}
    -- Policy only: DEFER is never network acceptance; REJECT is not a transport action.
    function service.DecideConnection(engineAccount)
        if not available() then return "REJECT","SESSION_UNAVAILABLE" end
        if type(engineAccount)~="string" or #engineAccount==0 or #engineAccount>256 then
            note("d5_invalid_identity");return "REJECT","INVALID_ENGINE_ACCOUNT"
        end
        if (reservations[engineAccount] or 0)>0 then
            note("d5_reject_unenforced");return "REJECT","DUPLICATE_SESSION"
        end
        return "DEFER","PLAYER_REQUIRED"
    end
    function service.Connect() if not available() then return false,"SESSION_UNAVAILABLE" end;note("connect_observed");return true,"AWAITING_PLAYER" end
    local function spawn(p,account,unproven)
        if not available() then return nil,"SESSION_UNAVAILABLE" end
        if not key(p) or type(account)~="string" or #account==0 or #account>256 then return nil,"INVALID_CONNECTION" end
        if closed[p] then return nil,"CONNECTION_CLOSED" end
        if byPlayer[p] then
            if records[byPlayer[p]].engine_account_id~=account then return nil,"IDENTITY_MISMATCH" end
            if unproven then
                local rec=records[byPlayer[p]]
                rec.state,rec.client_ready="CONFLICT",false
                if accounts[account]==rec.id then accounts[account]=nil end
                note("reload_ownership_unproven")
            end
            return byPlayer[p],"DUPLICATE"
        end
        serial=serial+1;local id=prefix..":"..serial
        local conflict=unproven or (reservations[account] or 0)>0
        reservations[account]=(reservations[account] or 0)+1
        records[id]={id=id,player=p,engine_account_id=account,state=conflict and "CONFLICT" or "IDENTIFIED",client_ready=false}
        byPlayer[p]=id
        if not conflict then accounts[account]=id end
        note(unproven and "reload_ownership_unproven" or (conflict and "account_conflict" or "session_created"))
        return id,conflict and "ACCOUNT_CONFLICT" or nil
    end
    function service.Spawn(p,account) return spawn(p,account,key(p) and unprovenPlayers[p]==true) end
    function service.AdoptExisting(p,account)
        if not available() then return nil,"SESSION_UNAVAILABLE" end
        if key(p) then unprovenPlayers[p]=true end
        return spawn(p,account,true)
    end
    function service.Ready(p)
        if not available() then return false,"SESSION_UNAVAILABLE" end
        local id=key(p) and byPlayer[p];local rec=id and records[id]
        if not rec then return false,"SESSION_NOT_FOUND" end
        if rec.state=="CONFLICT" then return false,"ACCOUNT_CONFLICT" end
        if rec.client_ready then return true,"DUPLICATE" end
        rec.client_ready=true;note("client_ready");return true
    end
    -- Account-only notifications cannot identify a connection incarnation. Never close by account.
    function service.Disconnect()
        if not available() then return false,"SESSION_UNAVAILABLE" end
        disconnects=disconnects+1;note("disconnect_unmatched_preserved")
        return true,"AWAITING_DESTROY"
    end
    function service.Destroy(p)
        if not alive then return false,"SESSION_UNAVAILABLE" end
        if not key(p) then return false,"INVALID_CONNECTION" end
        closed[p]=true
        local id=byPlayer[p];if not id then ignoredDestroy=ignoredDestroy+1;return true,"ALREADY_CLOSED" end
        local rec=records[id]
        if accounts[rec.engine_account_id]==id then accounts[rec.engine_account_id]=nil end
        reservations[rec.engine_account_id]=reservations[rec.engine_account_id]-1
        if reservations[rec.engine_account_id]==0 then reservations[rec.engine_account_id]=nil end
        byPlayer[p],records[id]=nil,nil;cleanups=cleanups+1;note("session_closed");return true
    end
    -- Internal server composition only; never exposed on View. Account is cross-checked.
    function service.ResolveEnginePlayer(p,account)
        if not available() or not key(p) then return nil end
        local id=byPlayer[p];local rec=id and records[id]
        if not rec or rec.player~=p or rec.engine_account_id~=account or rec.state~="IDENTIFIED" then return nil end
        return snapshot(rec)
    end
    -- Internal (D5 A, 2026-11-21): a CONFLICT record whose account has another IDENTIFIED owner
    -- is a real second login. Reload-unproven records report UNPROVEN and are never rejected here.
    function service.ConflictOf(p)
        if not available() or not key(p) then return nil end
        local id=byPlayer[p];local rec=id and records[id]
        if not rec or rec.state~="CONFLICT" then return nil end
        local owner=accounts[rec.engine_account_id];local holder=owner and records[owner]
        if owner~=id and holder and holder.state=="IDENTIFIED" then
            return {kind="DUPLICATE_ACCOUNT",account=rec.engine_account_id,holder=holder.player}
        end
        return {kind="UNPROVEN"}
    end
    function service.Unload() alive=false;records,byPlayer,accounts,reservations={},{},{},{};closed=setmetatable({}, {__mode="k"});unprovenPlayers=setmetatable({}, {__mode="k"}) end
    return service
end
function Session.Bind(service, server, player)
    server.Subscribe("PlayerConnect",function(_,engineAccount)
        service.Connect()
        service.DecideConnection(engineAccount) -- no deprecated event return or unsafe kick
    end)
    server.Subscribe("PlayerDisconnect",function() service.Disconnect() end)
    local function observe(p,existing)
        local ok,account=pcall(function()return p:GetAccountID()end)
        if existing then service.AdoptExisting(p,ok and account or nil)
        elseif ok then service.Spawn(p,account) end
    end
    player.Subscribe("Spawn",function(p) observe(p,false) end)
    player.Subscribe("Ready",function(p)service.Ready(p)end)
    player.Subscribe("Destroy",function(p)service.Destroy(p)end)
    -- GetAll is inventory, not proof of previous ownership. Never choose an owner here.
    for _,p in pairs(player.GetAll()) do observe(p,true) end
end
return Session