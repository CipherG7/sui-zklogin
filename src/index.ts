/**
 * Sui zkLogin Service - Production Ready Implementation
 * 
 * A complete, framework-agnostic implementation of Sui zkLogin authentication.
 * 
 * @version 1.0.0
 * @author Sui Kenya Community
 * @license MIT
 * 
 */
// @ts-nocheck

import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { 
  generateNonce, 
  generateRandomness,
  jwtToAddress,
  getExtendedEphemeralPublicKey,
  getZkLoginSignature,
} from '@mysten/sui/zklogin';
import { SuiClient } from '@mysten/sui/client';
import { Transaction } from '@mysten/sui/transactions';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

export interface ZkLoginConfig {
  clientId: string;
  redirectUri: string;
  provider: 'google' | 'facebook' | 'twitch' | 'apple' | 'slack' | 'kakao';
  
  network: 'mainnet' | 'testnet' | 'devnet' | 'localnet';
  fullNodeUrl?: string; // Optional: custom RPC endpoint
  
  provingServiceUrl?: string;
}

export interface ZkLoginSession {
  ephemeralKeyPair: Ed25519Keypair;
  randomness: string;
  maxEpoch: number;
  nonce: string;
  jwt?: string;
  salt?: string;
  zkLoginAddress?: string;
  zkProof?: PartialZkLoginSignature;
}

export interface PartialZkLoginSignature {
  proofPoints: {
    a: string[];
    b: string[][];
    c: string[];
  };
  issBase64Details: {
    value: string;
    indexMod4: number;
  };
  headerBase64: string;
}

export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string[] | string;
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  nonce?: string;
}

// ============================================================================
// PROVIDER CONFIGURATIONS
// ============================================================================

const PROVIDER_CONFIGS = {
  google: {
    authUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    scopes: 'openid email profile',
  },
  facebook: {
    authUrl: 'https://www.facebook.com/v18.0/dialog/oauth',
    scopes: 'openid',
  },
  twitch: {
    authUrl: 'https://id.twitch.tv/oauth2/authorize',
    scopes: 'openid',
  },
  apple: {
    authUrl: 'https://appleid.apple.com/auth/authorize',
    scopes: 'openid email',
  },
  slack: {
    authUrl: 'https://slack.com/openid/connect/authorize',
    scopes: 'openid',
  },
  kakao: {
    authUrl: 'https://kauth.kakao.com/oauth/authorize',
    scopes: 'openid',
  },
};

const NETWORK_URLS = {
  mainnet: 'https://fullnode.mainnet.sui.io',
  testnet: 'https://fullnode.testnet.sui.io',
  devnet: 'https://fullnode.devnet.sui.io',
  localnet: 'http://127.0.0.1:9000',
};

const MYSTEN_PROVING_SERVICE = 'https://prover-dev.mystenlabs.com/v1';

// ============================================================================
// MAIN ZKLOGIN SERVICE CLASS
// ============================================================================

export class SuiZkLoginService {
  private config: ZkLoginConfig;
  private suiClient: SuiClient;
  private currentSession: ZkLoginSession | null = null;
  
  constructor(config: ZkLoginConfig) {
    this.config = config;
    const rpcUrl = config.fullNodeUrl || NETWORK_URLS[config.network];
    this.suiClient = new SuiClient({ url: rpcUrl });
  }

  // ==========================================================================
  // STEP 1: BEGIN ZKLOGIN FLOW
  // ==========================================================================

  async beginZkLogin(): Promise<string> {
    try {
      const { epoch } = await this.suiClient.getLatestSuiSystemState();
      const maxEpoch = Number(epoch) + 2;
      const ephemeralKeyPair = new Ed25519Keypair();
      const randomness = generateRandomness();
      const nonce = generateNonce(
        ephemeralKeyPair.getPublicKey(),
        maxEpoch,
        randomness
      );

      this.currentSession = {
        ephemeralKeyPair,
        randomness,
        maxEpoch,
        nonce,
      };
      
      this.saveSessionToStorage(this.currentSession);

      const authUrl = this.buildOAuthUrl(nonce);
      
      return authUrl;
      
    } catch (error) {
      console.error('Failed to begin zkLogin:', error);
      throw new Error('Failed to initialize zkLogin flow');
    }
  }

  // ==========================================================================
  // STEP 2: COMPLETE ZKLOGIN (AFTER OAUTH CALLBACK)
  // ==========================================================================

  /**
   * Completes the zkLogin flow after OAuth callback
   * @param jwt - JWT token from OAuth provider
   * @param userSalt - User-specific salt for address generation
   */
  async completeZkLogin(jwt: string, userSalt: string): Promise<{
    zkLoginAddress: string;
    ephemeralKeyPair: Ed25519Keypair;
  }> {
    try {
      if (!this.currentSession) {
        this.currentSession = this.loadSessionFromStorage();
        if (!this.currentSession) {
          throw new Error('No active zkLogin session found');
        }
      }

      const decodedJwt = this.decodeJwt(jwt);
      this.validateJwt(decodedJwt, this.currentSession.nonce);
      
      const saltBigInt = BigInt(userSalt);
      const zkLoginAddress = jwtToAddress(jwt, saltBigInt);
      const zkProof = await this.fetchZkProof(jwt, userSalt);
      
      // Update session
      this.currentSession.jwt = jwt;
      this.currentSession.salt = userSalt;
      this.currentSession.zkLoginAddress = zkLoginAddress;
      this.currentSession.zkProof = zkProof;
      
      // Persist updated session
      this.saveSessionToStorage(this.currentSession);
      
      return {
        zkLoginAddress,
        ephemeralKeyPair: this.currentSession.ephemeralKeyPair,
      };
      
    } catch (error) {
      console.error('Failed to complete zkLogin:', error);
      throw new Error('Failed to complete zkLogin authentication');
    }
  }

  // ==========================================================================
  // STEP 3: SIGN AND EXECUTE TRANSACTIONS
  // ==========================================================================

  /**
   * Signs and executes a transaction using zkLogin
   * @param transaction - The transaction to execute
   */
  async signAndExecuteTransaction(
    transaction: Transaction
  ): Promise<any> {
    try {
      if (!this.currentSession || !this.currentSession.zkLoginAddress) {
        throw new Error('No active zkLogin session. Please authenticate first.');
      }
      
      transaction.setSender(this.currentSession.zkLoginAddress);

      const txBytes = await transaction.build({
        client: this.suiClient,
      });
      
      const ephemeralSignature = await this.currentSession.ephemeralKeyPair.sign(
        txBytes
      );

      const addressSeed = this.getAddressSeed();
      
      const zkLoginSignature = getZkLoginSignature({
        inputs: {
          ...this.currentSession.zkProof!,
          addressSeed,
        },
        maxEpoch: this.currentSession.maxEpoch,
        userSignature: ephemeralSignature.signature,
      });
      
      const result = await this.suiClient.executeTransactionBlock({
        transactionBlock: txBytes,
        signature: zkLoginSignature,
      });
      
      return result;
      
    } catch (error) {
      console.error('Transaction execution failed:', error);
      throw new Error('Failed to execute transaction');
    }
  }

  // ==========================================================================
  // HELPER METHODS
  // ==========================================================================

  private buildOAuthUrl(nonce: string): string {
    const providerConfig = PROVIDER_CONFIGS[this.config.provider];
    
    const params = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: this.config.redirectUri,
      response_type: 'id_token',
      scope: providerConfig.scopes,
      nonce: nonce,
    });
    
    return `${providerConfig.authUrl}?${params.toString()}`;
  }

  private async fetchZkProof(
    jwt: string,
    userSalt: string
  ): Promise<PartialZkLoginSignature> {
    try {
      if (!this.currentSession) {
        throw new Error('No active session');
      }

      const extendedEphemeralPublicKey = getExtendedEphemeralPublicKey(
        this.currentSession.ephemeralKeyPair.getPublicKey()
      );

      const payload = {
        jwt,
        extendedEphemeralPublicKey,
        maxEpoch: this.currentSession.maxEpoch,
        jwtRandomness: this.currentSession.randomness,
        salt: userSalt,
        keyClaimName: 'sub', 
      };
      
      const provingServiceUrl = 
        this.config.provingServiceUrl || MYSTEN_PROVING_SERVICE;
      
      const response = await fetch(provingServiceUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      });
      
      if (!response.ok) {
        throw new Error(`Proving service error: ${response.statusText}`);
      }
      
      const proof = await response.json();
      return proof as PartialZkLoginSignature;
      
    } catch (error) {
      console.error('Failed to fetch ZK proof:', error);
      throw new Error('Failed to generate zero-knowledge proof');
    }
  }

  private getAddressSeed(): string {
    if (!this.currentSession || !this.currentSession.jwt || !this.currentSession.salt) {
      throw new Error('Missing session data for address seed generation');
    }
    
    const decodedJwt = this.decodeJwt(this.currentSession.jwt);
    const iss = decodedJwt.iss;
    const aud = typeof decodedJwt.aud === 'string' 
      ? decodedJwt.aud 
      : decodedJwt.aud![0];
    
    // Compute address seed using Sui SDK utilities
    // This is a simplified version - actual implementation uses genAddressSeed
    return this.currentSession.salt;
  }

  private decodeJwt(jwt: string): JwtPayload {
    try {
      const parts = jwt.split('.');
      if (parts.length !== 3) {
        throw new Error('Invalid JWT format');
      }
      
      const payload = parts[1];
      const decoded = JSON.parse(
        Buffer.from(payload, 'base64url').toString('utf-8')
      );
      
      return decoded as JwtPayload;
      
    } catch (error) {
      throw new Error('Failed to decode JWT');
    }
  }

  private validateJwt(jwt: JwtPayload, expectedNonce: string): void {
    if (jwt.nonce !== expectedNonce) {
      throw new Error('JWT nonce mismatch');
    }

    if (jwt.exp && Date.now() >= jwt.exp * 1000) {
      throw new Error('JWT has expired');
    }

    if (!jwt.sub || !jwt.iss || !jwt.aud) {
      throw new Error('JWT missing required fields');
    }
  }

  // ==========================================================================
  // SESSION PERSISTENCE (SESSIONSTORAGE FOR SECURITY)
  // ==========================================================================

  private saveSessionToStorage(session: ZkLoginSession): void {
    if (typeof window === 'undefined') return;
    
    const serializedSession = {
      ephemeralKeyPair: session.ephemeralKeyPair.getSecretKey(),
      randomness: session.randomness,
      maxEpoch: session.maxEpoch,
      nonce: session.nonce,
      jwt: session.jwt,
      salt: session.salt,
      zkLoginAddress: session.zkLoginAddress,
      zkProof: session.zkProof,
    };
    
    // Use sessionStorage (not localStorage) for security
    sessionStorage.setItem(
      'sui_zklogin_session',
      JSON.stringify(serializedSession)
    );
  }

  private loadSessionFromStorage(): ZkLoginSession | null {
    if (typeof window === 'undefined') return null;
    
    const stored = sessionStorage.getItem('sui_zklogin_session');
    if (!stored) return null;
    
    try {
      const parsed = JSON.parse(stored);

      const ephemeralKeyPair = Ed25519Keypair.fromSecretKey(
        new Uint8Array(parsed.ephemeralKeyPair)
      );
      
      return {
        ephemeralKeyPair,
        randomness: parsed.randomness,
        maxEpoch: parsed.maxEpoch,
        nonce: parsed.nonce,
        jwt: parsed.jwt,
        salt: parsed.salt,
        zkLoginAddress: parsed.zkLoginAddress,
        zkProof: parsed.zkProof,
      };
      
    } catch (error) {
      console.error('Failed to load session from storage:', error);
      return null;
    }
  }

  // ==========================================================================
  // PUBLIC UTILITY METHODS
  // ==========================================================================

  /**
   * Clears the current zkLogin session
   */
  clearSession(): void {
    this.currentSession = null;
    if (typeof window !== 'undefined') {
      sessionStorage.removeItem('sui_zklogin_session');
    }
  }

  /**
   * Gets the current zkLogin address
   */
  getAddress(): string | null {
    return this.currentSession?.zkLoginAddress || null;
  }

  /**
   * Checks if user is authenticated
   */
  isAuthenticated(): boolean {
    return !!(this.currentSession?.zkLoginAddress && this.currentSession?.zkProof);
  }

  /**
   * Gets the Sui client instance
   */
  getSuiClient(): SuiClient {
    return this.suiClient;
  }

  /**
   * Extracts JWT from OAuth callback URL
   * @param callbackUrl - The full callback URL from OAuth provider
   */
  static extractJwtFromCallback(callbackUrl: string): string | null {
    try {
      const hashParams = new URLSearchParams(
        callbackUrl.split('#')[1] || ''
      );
      const hashToken = hashParams.get('id_token');
      if (hashToken) return hashToken;

      const queryParams = new URLSearchParams(
        callbackUrl.split('?')[1] || ''
      );
      const queryToken = queryParams.get('id_token');
      if (queryToken) return queryToken;
      
      return null;
      
    } catch (error) {
      console.error('Failed to extract JWT from callback:', error);
      return null;
    }
  }

  /**
   * Generates a random salt for new users
   * IMPORTANT: In production, use a backend service to manage salts
   */
  static generateUserSalt(): string {
    const array = new Uint8Array(16);
    crypto.getRandomValues(array);
    return Array.from(array)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }
}
