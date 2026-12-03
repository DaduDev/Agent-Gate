-- Atomic per-tenant fixed-window budget cap and per-run canonical-args loop circuit breaker.
--
-- KEYS[1]: budget key (ag:{tenant_id}:budget)
-- KEYS[2]: loop key   (ag:{tenant_id}:loop:{run_id}:{tool_name}:{args_sha256})
--
-- ARGV[1]: cost_micros (integer >= 0)
-- ARGV[2]: max_budget_micros (integer >= 0)
-- ARGV[3]: budget_ttl_seconds (integer > 0)
-- ARGV[4]: max_loop_calls (integer >= 1)
-- ARGV[5]: loop_ttl_seconds (integer > 0)
--
-- Returns: {allowed (1|0), reason (string), budget_used_micros (int), loop_count (int), budget_ttl_remaining (int)}
-- Atomicity invariant: if either check fails, NEITHER counter is mutated.

local budget_key = KEYS[1]
local loop_key = KEYS[2]

local cost_micros = tonumber(ARGV[1])
local max_budget_micros = tonumber(ARGV[2])
local budget_ttl = tonumber(ARGV[3])
local max_loop_calls = tonumber(ARGV[4])
local loop_ttl = tonumber(ARGV[5])

local current_budget = tonumber(redis.call("GET", budget_key) or "0")
local current_loop = tonumber(redis.call("GET", loop_key) or "0")
local raw_budget_ttl = redis.call("TTL", budget_key)
local budget_ttl_remaining = raw_budget_ttl > 0 and raw_budget_ttl or 0

local next_budget = current_budget + cost_micros
local next_loop = current_loop + 1

if next_budget > max_budget_micros then
    return {0, "BUDGET_EXCEEDED", current_budget, current_loop, budget_ttl_remaining}
end

if next_loop > max_loop_calls then
    return {0, "LOOP_DETECTED", current_budget, current_loop, budget_ttl_remaining}
end

local new_budget = current_budget
if cost_micros > 0 then
    new_budget = redis.call("INCRBY", budget_key, cost_micros)
    if redis.call("TTL", budget_key) == -1 then
        redis.call("EXPIRE", budget_key, budget_ttl)
        budget_ttl_remaining = budget_ttl
    else
        local updated_ttl = redis.call("TTL", budget_key)
        budget_ttl_remaining = updated_ttl > 0 and updated_ttl or 0
    end
end

local new_loop = redis.call("INCR", loop_key)
if redis.call("TTL", loop_key) == -1 then
    redis.call("EXPIRE", loop_key, loop_ttl)
end

return {1, "ALLOWED", new_budget, new_loop, budget_ttl_remaining}
