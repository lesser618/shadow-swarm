-- Rollback for 001_shadow_swarm_events.sql
DROP POLICY IF EXISTS "owner_read_swarm_approvals" ON public.swarm_approvals;
DROP POLICY IF EXISTS "authenticated_read_swarm_approvals" ON public.swarm_approvals;
DROP POLICY IF EXISTS "owner_read_swarm_events" ON public.swarm_events;
DROP POLICY IF EXISTS "authenticated_read_swarm_events" ON public.swarm_events;
DROP TABLE IF EXISTS public.swarm_approvals;
DROP TABLE IF EXISTS public.swarm_events;
