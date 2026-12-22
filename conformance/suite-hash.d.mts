export function computeSuite(vectorsDir?: string, coreTierPath?: string): {
  suiteVersion: string;
  vectorSetHash: string;
  fullVectorSetHash: string;
  coreVectorSetHash: string;
  vectorCount: number;
  coreVectorCount: number;
  adversarialVectorCount: number;
  files: [string, string][];
};
