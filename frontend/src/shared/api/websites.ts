import { apiRequest } from "./client";

export type Website = {
  id: number;
  url: string;
  user_id: number;
  verification_status: "pending" | "verified" | "failed" | "expired";
  verification_method: string | null;
  verified_at: string | null;
  is_active: boolean;
  created_at: string;
};

type WebsiteRegistration = { website: Website };

export const listWebsites = (): Promise<Website[]> => apiRequest<Website[]>("/websites");

export function registerWebsite(url: string): Promise<WebsiteRegistration> {
  return apiRequest<WebsiteRegistration>("/websites", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
}
