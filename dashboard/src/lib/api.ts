import axios from 'axios';
import { HealthResponse, Orchestration, OrchestrationListItem, ScanConfig, ToolInfo } from './types';

const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' },
});

export async function getHealth(): Promise<HealthResponse> {
  const { data } = await api.get('/health');
  return data;
}

export async function startScan(config: ScanConfig): Promise<{ orchestration_id: string }> {
  const { data } = await api.post('/orchestrate', { config });
  return data;
}

export async function getOrchestrations(): Promise<OrchestrationListItem[]> {
  const { data } = await api.get('/orchestration');
  return data.orchestrations || [];
}

export async function getOrchestrationStatus(id: string): Promise<Orchestration> {
  const { data } = await api.get(`/orchestration/${id}/status`);
  return data;
}

export async function getOrchestrationResults(id: string): Promise<Orchestration> {
  const { data } = await api.get(`/orchestration/${id}/results`);
  return data;
}

export async function cancelOrchestration(id: string): Promise<void> {
  await api.delete(`/orchestration/${id}`);
}

export async function getTools(): Promise<Record<string, ToolInfo>> {
  const { data } = await api.get('/tools');
  return data.tools || {};
}

export default api;
