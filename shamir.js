const crypto = require('crypto');

// 256-bit prime number
const PRIME = BigInt('0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF');

class ShamirSecretSharing {
    /**
     * Modular multiplicative inverse using Fermat's Little Theorem
     * @param {bigint} a - The number to find the inverse of
     * @param {bigint} p - Prime modulus (defaults to PRIME)
     * @returns {bigint} The modular multiplicative inverse of a modulo p
     */
    static modInv(a, p = PRIME) {
        return this.modPow(a, p - 2n, p);
    }

    /**
     * Modular exponentiation (a^b mod m)
     */
    static modPow(base, exp, mod) {
        let result = 1n;
        base = base % mod;
        while (exp > 0n) {
            if (exp % 2n === 1n) {
                result = (result * base) % mod;
            }
            exp = exp >> 1n;
            base = (base * base) % mod;
        }
        return result;
    }

    /**
     * Perform Lagrange interpolation to find the y-value for given x
     */
    static lagrangeInterpolation(x, x_s, y_s, p = PRIME) {
        let result = 0n;
        const k = x_s.length;

        for (let i = 0; i < k; i++) {
            let term = y_s[i];
            for (let j = 0; j < k; j++) {
                if (i !== j) {
                    const denom = (x_s[i] - x_s[j] + p) % p;
                    const invDenom = this.modInv(denom, p);
                    term = (term * (x - x_s[j] + p) % p) * invDenom % p;
                }
            }
            result = (result + term) % p;
        }
        return result;
    }

    /**
     * Generate n shares of the secret, where any k shares can reconstruct the secret
     */
    static generateShares(secret, n, k, p = PRIME) {
        if (k > n) {
            throw new Error("k must be less than or equal to n");
        }

        // Generate random coefficients for the polynomial
        const coeffs = [BigInt(secret)];
        for (let i = 1; i < k; i++) {
            // Generate a random bigint between 1 and p-1
            const randomBytes = crypto.randomBytes(32);
            const randomBigInt = BigInt('0x' + randomBytes.toString('hex'));
            coeffs.push((randomBigInt % (p - 1n)) + 1n);
        }

        // Generate shares
        const shares = [];
        for (let x = 1; x <= n; x++) {
            let y = 0n;
            for (let j = 0; j < k; j++) {
                const term = coeffs[j] * this.modPow(BigInt(x), BigInt(j), p);
                y = (y + term) % p;
            }
            shares.push({
                x: x.toString(),
                value: y.toString(10),
                base: "10"
            });
        }

        return shares;
    }

    /**
     * Parse shares from the input format
     */
    static parseShares(sharesData) {
        const shares = [];
        
        for (const [key, value] of Object.entries(sharesData)) {
            if (key === 'keys') continue;
            
            try {
                const x = parseInt(key, 10);
                const base = parseInt(value.base || '10', 10);
                const y = BigInt(parseInt(value.value, base));
                
                shares.push({ x, y });
            } catch (error) {
                throw new Error(`Invalid share format for key ${key}: ${error.message}`);
            }
        }
        
        return shares;
    }

    /**
     * Reconstruct the secret from shares, detecting any fake shares
     */
    static detectAndReconstruct(sharesData, k) {
        const shares = this.parseShares(sharesData);
        
        if (shares.length < k) {
            throw new Error(`At least ${k} shares are required for reconstruction`);
        }

        // Try all combinations to find the most common secret
        const secretVotes = new Map();
        
        // Get all combinations of k shares
        const combinations = this.getCombinations(shares, k);
        
        for (const combination of combinations) {
            try {
                const x_s = combination.map(s => BigInt(s.x));
                const y_s = combination.map(s => s.y);
                const secret = this.lagrangeInterpolation(0n, x_s, y_s);
                const secretStr = secret.toString();
                
                secretVotes.set(secretStr, (secretVotes.get(secretStr) || 0) + 1);
            } catch (error) {
                // Skip invalid combinations
                continue;
            }
        }

        if (secretVotes.size === 0) {
            throw new Error("Could not reconstruct secret. Too many fake shares or invalid data.");
        }

        // Find the most common secret
        let bestSecret = '';
        let maxVotes = 0;
        
        for (const [secret, votes] of secretVotes.entries()) {
            if (votes > maxVotes) {
                maxVotes = votes;
                bestSecret = secret;
            }
        }

        // Find a valid subset that gives us the best secret
        let validSubset = null;
        
        for (const combination of combinations) {
            try {
                const x_s = combination.map(s => BigInt(s.x));
                const y_s = combination.map(s => s.y);
                
                if (this.lagrangeInterpolation(0n, x_s, y_s).toString() === bestSecret) {
                    validSubset = { x_s, y_s };
                    break;
                }
            } catch (error) {
                continue;
            }
        }

        if (!validSubset) {
            throw new Error("Could not find a valid subset of shares.");
        }

        // Identify fake shares
        const fakeShares = [];
        const { x_s, y_s } = validSubset;
        
        for (const share of shares) {
            try {
                const y_calc = this.lagrangeInterpolation(BigInt(share.x), x_s, y_s);
                
                if (y_calc !== share.y) {
                    fakeShares.push({
                        [share.x]: {
                            base: "10",
                            value: share.y.toString()
                        }
                    });
                }
            } catch (error) {
                fakeShares.push({
                    [share.x]: {
                        base: "10",
                        value: share.y.toString()
                    }
                });
            }
        }

        return {
            secret: bestSecret,
            fakeShares: fakeShares
        };
    }

    /**
     * Helper function to get all combinations of size k from array
     */
    static getCombinations(array, k) {
        const result = [];
        
        function combine(startIndex, current) {
            if (current.length === k) {
                result.push([...current]);
                return;
            }
            
            for (let i = startIndex; i < array.length; i++) {
                current.push(array[i]);
                combine(i + 1, current);
                current.pop();
            }
        }
        
        combine(0, []);
        return result;
    }
}

/**
 * Process Shamir's Secret Sharing operations based on JSON input
 */
function shamirProcess(inputJson) {
    try {
        const data = typeof inputJson === 'string' ? JSON.parse(inputJson) : inputJson;
        
        // Validate input
        if (!data.keys || typeof data.keys !== 'object') {
            throw new Error("Missing or invalid 'keys' section in input");
        }
        
        const { n, k } = data.keys;
        
        if (typeof n !== 'number' || !Number.isInteger(n) || 
            typeof k !== 'number' || !Number.isInteger(k) || 
            n <= 0 || k <= 0) {
            throw new Error("n and k must be positive integers");
        }
        
        if (k > n) {
            throw new Error("k must be less than or equal to n");
        }
        
        // Check if this is a share generation or reconstruction request
        if (data.secret) {
            // Share generation
            const secretData = data.secret;
            
            if (!secretData || typeof secretData !== 'object' || !('value' in secretData)) {
                throw new Error("Invalid secret format");
            }
            
            const base = parseInt(secretData.base || '10', 10);
            const secret = BigInt(parseInt(secretData.value, base));
            
            if (secret < 0n || secret >= PRIME) {
                throw new Error(`Secret must be between 0 and ${PRIME - 1n}`);
            }
            
            // Generate shares
            const shares = ShamirSecretSharing.generateShares(secret, n, k);
            
            // Format response with only necessary information
            return {
                secret: secret.toString(),
                fake_shares: {}
            };
        } else {
            // Secret reconstruction
            const shareCount = Object.keys(data).length - 1; // -1 for the "keys" field
            
            if (shareCount < k) {
                throw new Error(`At least ${k} shares are required for reconstruction`);
            }
            
            // Reconstruct secret and find fake shares
            const { secret, fakeShares } = ShamirSecretSharing.detectAndReconstruct(data, k);
            
            // Format fake shares into simplified response
            const fakeSharesObj = {};
            fakeShares.forEach(share => {
                Object.assign(fakeSharesObj, share);
            });
            
            return {
                secret: secret,
                fake_shares: fakeSharesObj
            };
        }
    } catch (error) {
        return {
            status: "error",
            message: error.message
        };
    }
}

// Command-line interface
if (require.main === module) {
    const fs = require('fs');
    const path = require('path');
    
    // Check if a file was provided as an argument
    if (process.argv.length < 3) {
        console.log('Usage: node shamir.js <path-to-json-file>');
        console.log('Example: node shamir.js test.json');
        process.exit(1);
    }
    
    const filePath = process.argv[2];
    
    try {
        // Read and parse the input file
        const fileContent = fs.readFileSync(path.resolve(filePath), 'utf8');
        const inputData = JSON.parse(fileContent);
        
        // Process the input
        const result = shamirProcess(inputData);
        
        // Output the result
        console.log(JSON.stringify(result, null, 2));
    } catch (error) {
        console.error('Error:', error.message);
        if (error.code === 'ENOENT') {
            console.error(`File not found: ${filePath}`);
        } else if (error instanceof SyntaxError) {
            console.error('Invalid JSON in input file');
        }
        process.exit(1);
    }
}

module.exports = {
    ShamirSecretSharing,
    shamirProcess,
    PRIME
};
