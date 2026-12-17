import argparse
import os
import sys
import random
import json

# This file is for the evaluation: show that our state machine seeds actually do something
FIXED_SEED = 0x1337
 
def main():
    parser = argparse.ArgumentParser(description='Generate random seeds for fuzzing')
    parser.add_argument('-n', '--n', type=int, help='Amount of seeds to generate')
    parser.add_argument('-a', '--alphabet_file', type=str, help='Path to alphabet file (txt)')
    parser.add_argument('-o', '--output_dir', type=str, help='Output directory for generated seeds')
    parser.add_argument('-l', '--max-length', default=4, type=int, help="Max seed length")
    
    args = parser.parse_args()
    
    # Check if the alphabet file exists
    if not os.path.exists(args.alphabet_file):
        print(f"Error: Alphabet file '{args.alphabet_file}' not found")
        sys.exit(1)
    
    # Check if the output directory exists, create if not
    if not os.path.exists(args.output_dir):
        os.makedirs(args.output_dir)

    # Use seed
    seed = FIXED_SEED
    random.seed(seed)
    print(f"Using fixed seed: 0x{seed:x} ({seed})")
    
    print(f"Will generate {args.n} seeds using alphabet from '{args.alphabet_file}'")
    print(f"Seeds will be saved to '{args.output_dir}'")

    # Read symbols from the alphabet file
    with open(args.alphabet_file, 'r') as f:
        alphabet = [line.strip() for line in f if line.strip()]
    
    if not alphabet:
        print("Error: The alphabet is empty")
        sys.exit(1)

    print(f"Using alphabet with {len(alphabet)} symbols")

    # Generate random seeds
    for i in range(args.n):
        seed_length = random.randint(1, args.max_length)
        seed = [random.choice(alphabet) for _ in range(seed_length)]
        
        # Save the seed to a file
        seed_file = os.path.join(args.output_dir, f"s_rand_{i:04d}.txt")
        with open(seed_file, 'w') as f:
            json.dump(seed, f)
    
    print(f"Successfully generated {args.n} random seeds")


if __name__ == "__main__":
    main()
