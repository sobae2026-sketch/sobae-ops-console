// Which database is meant. The profile (targets.json, committed and reviewed) fixes project,
// control database id and source binding. The target record is written by the operator from the
// Supabase dashboard of that project: a second channel that does not come from the connection URL.
// Its anchor is an Auth user UUID, which is random and exists only in that project's auth.users.
import { readFileSync } from 'node:fs'
import { ControlSafeError } from './errors.ts'

export type Environment = 'local' | 'staging' | 'production'

export interface Profile {
  environment: Environment
  project_ref: string
  control_database_id: string
  auth_issuer: string
  writes_enabled: boolean
  capture_allowed: boolean
  source: { database_id: string; package_id: string; package_sha256: string }
}

export interface TargetRecord {
  auth_anchor_user_id: string
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export function loadProfile(file: string, environment: Environment): Profile {
  const entry = (JSON.parse(readFileSync(file, 'utf8')) as Record<string, Omit<Profile, 'environment' | 'auth_issuer'>>)[environment]
  if (!entry || !UUID.test(entry.control_database_id)) throw new ControlSafeError('CONTROL_PROFILE_INVALID')
  return { ...entry, environment, auth_issuer: `https://${entry.project_ref}.supabase.co/auth/v1` }
}

export function loadTargetRecord(file: string, profile: Profile): TargetRecord {
  let value: Record<string, unknown>
  try {
    value = JSON.parse(readFileSync(file, 'utf8').replace(/^﻿/, ''))
  } catch {
    throw new ControlSafeError('CONTROL_TARGET_RECORD_UNREADABLE')
  }
  const keys = ['environment', 'project_ref', 'auth_issuer', 'auth_anchor_user_id', 'source', 'confirmed_by', 'confirmed_at']
  const text = (key: string) => (typeof value?.[key] === 'string' ? (value[key] as string) : '')
  if (!value || Object.keys(value).sort().join() !== [...keys].sort().join()
    || value.source !== 'supabase-dashboard' || !text('confirmed_by').trim()
    || !/^\d{4}-\d{2}-\d{2}$/.test(text('confirmed_at')) || !UUID.test(text('auth_anchor_user_id')))
    throw new ControlSafeError('CONTROL_TARGET_RECORD_INVALID')
  if (value.environment !== profile.environment || value.project_ref !== profile.project_ref || value.auth_issuer !== profile.auth_issuer)
    throw new ControlSafeError('CONTROL_TARGET_RECORD_MISMATCH')
  return { auth_anchor_user_id: text('auth_anchor_user_id') }
}
